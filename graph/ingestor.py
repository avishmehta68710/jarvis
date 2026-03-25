import json
import os
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase

from graph.parser.action_parser import discover_action_files, find_owning_action_file, parse_action_file
from graph.parser.dep_resolver import fetch_action_definition, resolve_transitive_deps
from graph.parser.workflow_parser import (
    ParsedEnvVar,
    ParsedExpression,
    ParsedInput,
    ParsedJob,
    ParsedOutput,
    ParsedStep,
    ParsedWorkflow,
    extract_container_refs,
)


def _iter_permissions(raw_permissions: Any) -> list[tuple[str, str]]:
    if not raw_permissions:
        return []
    if isinstance(raw_permissions, dict):
        return [(str(name), str(level)) for name, level in raw_permissions.items()]
    if isinstance(raw_permissions, str):
        normalized = raw_permissions.strip()
        if not normalized:
            return []
        return [("__global__", normalized)]
    return [("__global__", str(raw_permissions))]


def _job_container_refs(job: ParsedJob) -> list[str]:
    refs: list[str] = []
    job_refs, _ = extract_container_refs(job.container)
    refs.extend(job_refs)
    for service in (job.services or {}).values():
        service_refs, _ = extract_container_refs(service)
        refs.extend(service_refs)
    return sorted(set(refs))


def _job_container_ref_modes(job: ParsedJob) -> list[str]:
    modes: list[str] = []
    _, job_modes = extract_container_refs(job.container)
    modes.extend(job_modes)
    for service in (job.services or {}).values():
        _, service_modes = extract_container_refs(service)
        modes.extend(service_modes)
    return sorted(set(modes))


class GraphIngestor:
    def __init__(self):
        self.driver = GraphDatabase.driver(
            os.getenv("NEO4J_URI"),
            auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASS")),
        )

    def setup_schema(self):
        with self.driver.session() as s:
            s.run("CREATE CONSTRAINT IF NOT EXISTS FOR (w:Workflow) REQUIRE w.graph_key IS UNIQUE")
            s.run("CREATE CONSTRAINT IF NOT EXISTS FOR (a:Action) REQUIRE a.uses IS UNIQUE")
            s.run("CREATE CONSTRAINT IF NOT EXISTS FOR (af:ActionFile) REQUIRE af.graph_key IS UNIQUE")
            s.run("CREATE CONSTRAINT IF NOT EXISTS FOR (j:Job) REQUIRE j.graph_key IS UNIQUE")
            s.run("CREATE CONSTRAINT IF NOT EXISTS FOR (s:Step) REQUIRE s.graph_key IS UNIQUE")
            s.run("CREATE INDEX IF NOT EXISTS FOR (t:Trigger) ON (t.type)")
            s.run("CREATE INDEX IF NOT EXISTS FOR (w:Workflow) ON (w.file_name)")
            s.run("CREATE INDEX IF NOT EXISTS FOR (w:Workflow) ON (w.relative_path)")
            s.run("CREATE INDEX IF NOT EXISTS FOR (r:Runner) ON (r.label)")
            s.run("CREATE INDEX IF NOT EXISTS FOR (c:ContextSource) ON (c.name)")

    def _action_file_key(self, repo_name: str, relative_path: str) -> str:
        return f"{repo_name}:{relative_path}"

    def _workflow_key(self, repo_name: str, relative_path: str) -> str:
        return f"{repo_name}:{relative_path}"

    def _job_key(self, repo_name: str, workflow_relative_path: str, job_id: str) -> str:
        return f"{repo_name}:{workflow_relative_path}:{job_id}"

    def _step_key(self, repo_name: str, workflow_relative_path: str, job_id: str, step_id: str) -> str:
        return f"{repo_name}:{workflow_relative_path}:{job_id}:{step_id}"

    def ingest_action_files(self, repo_name: str, repo_path: Path):
        for action_file in discover_action_files(repo_path):
            metadata = parse_action_file(action_file)
            if not metadata:
                continue
            relative_path = str(action_file.resolve().relative_to(repo_path.resolve()))
            action_file_key = self._action_file_key(repo_name, relative_path)
            with self.driver.session() as s:
                s.run(
                    """
                    MERGE (af:ActionFile {graph_key: $graph_key})
                    SET af.repo = $repo,
                        af.path = $path,
                        af.relative_path = $relative_path,
                        af.name = $name,
                        af.description = $description,
                        af.runs_using = $runs_using,
                        af.runs_main = $runs_main,
                        af.runs_post = $runs_post,
                        af.inputs_declared = $inputs_declared,
                        af.outputs_declared = $outputs_declared
                    """,
                    graph_key=action_file_key,
                    repo=repo_name,
                    path=str(action_file),
                    relative_path=relative_path,
                    name=metadata.name,
                    description=metadata.description,
                    runs_using=metadata.runs_using,
                    runs_main=metadata.runs_main,
                    runs_post=metadata.runs_post,
                    inputs_declared=[item["key"] for item in metadata.inputs],
                    outputs_declared=[item["key"] for item in metadata.outputs],
                )

    def ingest_workflow(self, wf: ParsedWorkflow, repo_name: str, repo_path: Path):
        workflow_key = self._workflow_key(repo_name, wf.relative_path)
        with self.driver.session() as s:
            s.run(
                """
                MERGE (w:Workflow {graph_key: $graph_key})
                SET w.name = $name,
                    w.path = $path,
                    w.file_name = $file_name,
                    w.relative_path = $relative_path,
                    w.repo = $repo,
                    w.has_pull_request_target = $has_prt,
                    w.triggers = $triggers
                """,
                graph_key=workflow_key,
                path=wf.path,
                name=wf.name,
                file_name=wf.file_name,
                relative_path=wf.relative_path,
                repo=repo_name,
                has_prt=wf.has_pull_request_target,
                triggers=wf.triggers,
            )

            owning_action_file = find_owning_action_file(Path(wf.path), repo_path)
            if owning_action_file is not None:
                action_relative_path = str(owning_action_file.resolve().relative_to(repo_path.resolve()))
                s.run(
                    """
                    MATCH (af:ActionFile {graph_key: $action_file_key})
                    MATCH (w:Workflow {graph_key: $workflow_key})
                    MERGE (af)-[:OWNS_WORKFLOW]->(w)
                    MERGE (w)-[:BELONGS_TO_ACTION_FILE]->(af)
                    """,
                    action_file_key=self._action_file_key(repo_name, action_relative_path),
                    workflow_key=workflow_key,
                )

            for trigger in wf.triggers:
                s.run(
                    """
                    MERGE (t:Trigger {type: $type})
                    SET t.is_dangerous = $dangerous
                    WITH t
                    MATCH (w:Workflow {graph_key: $workflow_key})
                    MERGE (t)-[:TRIGGERS]->(w)
                    """,
                    type=trigger,
                    dangerous=trigger in ["pull_request_target", "issue_comment", "workflow_run"],
                    workflow_key=workflow_key,
                )

            for perm, level in _iter_permissions(wf.permissions):
                s.run(
                    """
                    MERGE (p:Permission {name: $name, level: $level})
                    WITH p
                    MATCH (w:Workflow {graph_key: $workflow_key})
                    MERGE (w)-[:HAS_PERMISSION]->(p)
                    """,
                    name=perm,
                    level=str(level),
                    workflow_key=workflow_key,
                )

            self._ingest_inputs(s, workflow_key, "workflow", workflow_key, wf.inputs)
            self._ingest_env(s, workflow_key, "workflow", workflow_key, wf.env)
            self._ingest_outputs(s, workflow_key, "workflow", workflow_key, wf.outputs)

            for job in wf.jobs:
                self._ingest_job(s, repo_name, wf, job, repo_path)

    def _ingest_job(self, s, repo_name: str, wf: ParsedWorkflow, job: ParsedJob, repo_path: Path):
        workflow_key = self._workflow_key(repo_name, wf.relative_path)
        job_key = self._job_key(repo_name, wf.relative_path, job.id)
        s.run(
            """
            MATCH (j:Job)
            WHERE j.id = $id
              AND (
                j.graph_key = $graph_key
                OR j.workflow_key = $workflow_key
                OR j.workflow_path = $wf_relative_path
                OR j.workflow_path ENDS WITH $wf_relative_path
              )
            SET j.graph_key = $graph_key,
                j.workflow_key = $workflow_key,
                j.workflow_path = $wf_relative_path
            """,
            id=job.id,
            graph_key=job_key,
            workflow_key=workflow_key,
            wf_relative_path=wf.relative_path,
        )
        s.run(
            """
            MERGE (j:Job {graph_key: $graph_key})
            SET j.name = $name,
                j.id = $id,
                j.workflow_path = $wf_path,
                j.workflow_key = $workflow_key,
                j.runs_on = $runs_on,
                j.is_self_hosted = $self_hosted,
                j.if_condition = $if_condition,
                j.environment = $environment,
                j.strategy = $strategy,
                j.container = $container,
                j.services = $services,
                j.container_image_refs = $container_image_refs,
                j.container_ref_modes = $container_ref_modes,
                j.uses = $uses,
                j.secrets_inherited = $secrets_inherited
            WITH j
            MATCH (w:Workflow {graph_key: $workflow_key})
            MERGE (w)-[:HAS_JOB]->(j)
            """,
            graph_key=job_key,
            id=job.id,
            wf_path=wf.relative_path,
            workflow_key=workflow_key,
            name=job.name,
            runs_on=job.runs_on,
            self_hosted=job.is_self_hosted,
            if_condition=job.if_condition or "",
            environment="" if job.environment is None else str(job.environment),
            strategy=json.dumps(job.strategy, sort_keys=True),
            container=json.dumps(job.container, sort_keys=True),
            services=json.dumps(job.services, sort_keys=True),
            container_image_refs=_job_container_refs(job),
            container_ref_modes=_job_container_ref_modes(job),
            uses=job.uses or "",
            secrets_inherited=job.secrets_inherited,
        )

        s.run(
            """
            MATCH (w:Workflow {graph_key: $workflow_key})-[:BELONGS_TO_ACTION_FILE]->(af:ActionFile)
            MATCH (j:Job {graph_key: $job_key})
            MERGE (af)-[:OWNS_JOB]->(j)
            """,
            workflow_key=workflow_key,
            job_key=job_key,
        )

        if job.runs_on:
            s.run(
                """
                MERGE (r:Runner {label: $label})
                WITH r
                MATCH (j:Job {graph_key: $job_key})
                MERGE (j)-[:RUNS_ON]->(r)
                """,
                label=job.runs_on,
                job_key=job_key,
            )

        for need in job.needs:
            s.run(
                """
                MATCH (src:Job {graph_key: $src_job_key})
                MATCH (dst:Job {graph_key: $dst_job_key})
                MERGE (src)-[:NEEDS]->(dst)
                """,
                src_job_key=job_key,
                dst_job_key=self._job_key(repo_name, wf.relative_path, need),
            )

        for perm, level in _iter_permissions(job.permissions):
            s.run(
                """
                MERGE (p:Permission {name: $name, level: $level})
                WITH p
                MATCH (j:Job {graph_key: $job_key})
                MERGE (j)-[:HAS_PERMISSION]->(p)
                """,
                name=perm,
                level=str(level),
                job_key=job_key,
            )

        self._ingest_inputs(s, workflow_key, "job", job_key, job.with_inputs, job_id=job_key)
        self._ingest_env(s, workflow_key, "job", job_key, job.env, job_id=job_key)
        self._ingest_outputs(s, workflow_key, "job", job_key, job.outputs, job_id=job_key)
        self._ingest_expressions(s, workflow_key, "job", job_key, job.expressions, job_id=job_key)
        self._ingest_job_output_dependencies(s, repo_name, wf, job)

        if job.uses:
            self._ingest_reusable_workflow(s, workflow_key, job_key, job)

        previous_step_id = None
        for step in job.steps:
            self._ingest_step(s, repo_name, wf, job, step, repo_path)
            if previous_step_id is not None:
                s.run(
                    """
                    MATCH (prev:Step {graph_key: $prev_step_key})
                    MATCH (curr:Step {graph_key: $curr_step_key})
                    MERGE (prev)-[:NEXT]->(curr)
                    """,
                    prev_step_key=self._step_key(repo_name, wf.relative_path, job.id, previous_step_id),
                    curr_step_key=self._step_key(repo_name, wf.relative_path, job.id, step.id),
                )
            previous_step_id = step.id

    def _ingest_step(self, s, repo_name: str, wf: ParsedWorkflow, job: ParsedJob, step: ParsedStep, repo_path: Path):
        workflow_key = self._workflow_key(repo_name, wf.relative_path)
        job_key = self._job_key(repo_name, wf.relative_path, job.id)
        step_key = self._step_key(repo_name, wf.relative_path, job.id, step.id)
        s.run(
            """
            MATCH (st:Step)
            WHERE st.id = $id
              AND st.job_id = $job_id
              AND (
                st.graph_key = $graph_key
                OR st.workflow_key = $workflow_key
                OR st.workflow_path = $wf_relative_path
                OR st.workflow_path ENDS WITH $wf_relative_path
              )
            SET st.graph_key = $graph_key,
                st.workflow_key = $workflow_key,
                st.workflow_path = $wf_relative_path
            """,
            id=step.id,
            job_id=job.id,
            graph_key=step_key,
            workflow_key=workflow_key,
            wf_relative_path=wf.relative_path,
        )
        s.run(
            """
            MERGE (st:Step {graph_key: $graph_key})
            SET st.name = $name,
                st.id = $id,
                st.job_id = $job_id,
                st.workflow_path = $wf_path,
                st.workflow_key = $workflow_key,
                st.idx = $idx,
                st.uses = $uses,
                st.run = $run,
                st.if_condition = $if_condition,
                st.shell = $shell,
                st.working_directory = $working_directory,
                st.is_mutable_ref = $mutable,
                st.ref_type = $ref_type,
                st.ref_value = $ref_value,
                st.is_external_action = $is_external_action,
                st.is_local_action = $is_local_action,
                st.is_reusable_workflow = $is_reusable_workflow,
                st.dynamic_uses_ref = $dynamic_uses_ref,
                st.secrets = $secrets,
                st.tainted_sources = $tainted_sources,
                st.sink_types = $sink_types,
                st.downloads_remote_script = $downloads_remote_script,
                st.package_installs = $package_installs,
                st.container_image_refs = $container_image_refs,
                st.container_ref_modes = $container_ref_modes,
                st.publishes_artifacts = $publishes_artifacts,
                st.uploads_artifacts = $uploads_artifacts,
                st.downloads_artifacts = $downloads_artifacts,
                st.artifact_names = $artifact_names,
                st.uses_cache = $uses_cache,
                st.cache_keys = $cache_keys,
                st.checks_out_repo = $checks_out_repo,
                st.checkout_ref_is_pr_head = $checkout_ref_is_pr_head,
                st.checkout_persist_credentials = $checkout_persist_credentials,
                st.requests_oidc_token = $requests_oidc_token,
                st.cloud_auth_actions = $cloud_auth_actions
            WITH st
            MATCH (j:Job {graph_key: $job_key})
            MERGE (j)-[:HAS_STEP]->(st)
            """,
            graph_key=step_key,
            id=step.id,
            job_id=job.id,
            wf_path=wf.relative_path,
            workflow_key=workflow_key,
            job_key=job_key,
            name=step.name,
            idx=step.index,
            uses=step.uses or "",
            run=step.run or "",
            if_condition=step.if_condition or "",
            shell=step.shell or "",
            working_directory=step.working_directory or "",
            mutable=step.is_mutable_ref,
            ref_type=step.ref_type or "none",
            ref_value=step.ref_value or "",
            is_external_action=step.is_external_action,
            is_local_action=step.is_local_action,
            is_reusable_workflow=step.is_reusable_workflow,
            dynamic_uses_ref=step.dynamic_uses_ref,
            secrets=step.secrets_referenced,
            tainted_sources=step.tainted_sources,
            sink_types=step.sink_types,
            downloads_remote_script=step.downloads_remote_script,
            package_installs=step.package_installs,
            container_image_refs=step.container_image_refs,
            container_ref_modes=step.container_ref_modes,
            publishes_artifacts=step.publishes_artifacts,
            uploads_artifacts=step.uploads_artifacts,
            downloads_artifacts=step.downloads_artifacts,
            artifact_names=step.artifact_names,
            uses_cache=step.uses_cache,
            cache_keys=step.cache_keys,
            checks_out_repo=step.checks_out_repo,
            checkout_ref_is_pr_head=step.checkout_ref_is_pr_head,
            checkout_persist_credentials=step.checkout_persist_credentials,
            requests_oidc_token=step.requests_oidc_token,
            cloud_auth_actions=step.cloud_auth_actions,
        )

        s.run(
            """
            MATCH (w:Workflow {graph_key: $workflow_key})-[:BELONGS_TO_ACTION_FILE]->(af:ActionFile)
            MATCH (st:Step {graph_key: $step_key})
            MERGE (af)-[:OWNS_STEP]->(st)
            """,
            workflow_key=workflow_key,
            step_key=step_key,
        )

        self._ingest_env(s, workflow_key, "step", step_key, step.env, job_id=job_key, step_id=step_key)
        self._ingest_inputs(
            s,
            workflow_key,
            "step",
            step_key,
            step.with_inputs,
            job_id=job_key,
            step_id=step_key,
        )
        self._ingest_outputs(
            s,
            workflow_key,
            "step",
            step_key,
            step.outputs,
            job_id=job_key,
            step_id=step_key,
        )
        self._ingest_expressions(
            s,
            workflow_key,
            "step",
            step_key,
            step.expressions,
            job_id=job_key,
            step_id=step_key,
        )
        self._ingest_step_output_dependencies(s, repo_name, wf, job, step)

        if step.tainted_sources:
            for source in step.tainted_sources:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $source})
                    WITH src
                    MATCH (st:Step {graph_key: $step_key})
                    MERGE (src)-[:FLOWS_TO {sink: 'step'}]->(st)
                    """,
                    source=source,
                    step_key=step_key,
                )

        if step.uses:
            if step.is_reusable_workflow:
                self._ingest_step_reusable_workflow(s, workflow_key, step_key, step)
            else:
                self._ingest_action_usage(s, workflow_key, step_key, step, repo_path)

    def _ingest_reusable_workflow(self, s, workflow_key: str, job_key: str, job: ParsedJob):
        s.run(
            """
            MERGE (rw:ReusableWorkflow {uses: $uses})
            SET rw.secrets_inherited = $secrets_inherited
            WITH rw
            MATCH (j:Job {graph_key: $job_key})
            MERGE (j)-[:CALLS_WORKFLOW]->(rw)
            """,
            uses=job.uses,
            secrets_inherited=job.secrets_inherited,
            job_key=job_key,
        )

    def _ingest_step_reusable_workflow(self, s, workflow_key: str, step_key: str, step: ParsedStep):
        s.run(
            """
            MERGE (rw:ReusableWorkflow {uses: $uses})
            WITH rw
            MATCH (st:Step {graph_key: $step_key})
            MERGE (st)-[:CALLS_WORKFLOW]->(rw)
            """,
            uses=step.uses,
            step_key=step_key,
        )

    def _ingest_action_usage(self, s, workflow_key: str, step_key: str, step: ParsedStep, repo_path: Path):
        if step.uses.startswith("docker://"):
            s.run(
                """
                MERGE (a:Action {uses: $uses})
                SET a.kind = 'docker', a.ref = $ref
                WITH a
                MATCH (st:Step {graph_key: $step_key})
                MERGE (st)-[:USES_ACTION {depth: 0}]->(a)
                """,
                uses=step.uses,
                ref=step.ref_value or "",
                step_key=step_key,
            )
            return

        metadata = self._resolve_action_metadata(step.uses, repo_path)
        deps = resolve_transitive_deps(step.uses) if not step.is_local_action else [self._local_action_dep(step.uses)]
        for dep in deps:
            if not dep:
                continue
            s.run(
                """
                MERGE (a:Action {uses: $uses})
                SET a.owner_repo = $owner_repo,
                    a.ref = $ref,
                    a.ref_type = $ref_type,
                    a.is_mutable = $mutable,
                    a.depth = $depth,
                    a.kind = $kind,
                    a.name = COALESCE($name, a.name),
                    a.description = COALESCE($description, a.description),
                    a.inputs_declared = $inputs_declared,
                    a.outputs_declared = $outputs_declared,
                    a.runs_using = $runs_using,
                    a.runs_main = $runs_main,
                    a.runs_post = $runs_post
                WITH a
                MATCH (st:Step {graph_key: $step_key})
                MERGE (st)-[:USES_ACTION {depth: $depth}]->(a)
                """,
                uses=dep["uses"],
                owner_repo=dep.get("owner_repo", ""),
                ref=dep.get("ref", ""),
                ref_type=dep.get("ref_type", "none"),
                mutable=dep.get("is_mutable", False),
                depth=dep.get("depth", 0),
                kind="local" if dep["uses"].startswith("./") else "action",
                name=metadata.get("name", ""),
                description=metadata.get("description", ""),
                inputs_declared=metadata.get("inputs_declared", []),
                outputs_declared=metadata.get("outputs_declared", []),
                runs_using=metadata.get("runs_using", ""),
                runs_main=metadata.get("runs_main", ""),
                runs_post=metadata.get("runs_post", ""),
                step_key=step_key,
            )

    def _resolve_action_metadata(self, uses: str, repo_path: Path) -> dict[str, Any]:
        if uses.startswith("./"):
            action_dir = (repo_path / uses).resolve()
            for candidate in (action_dir / "action.yml", action_dir / "action.yaml"):
                if candidate.exists():
                    metadata = parse_action_file(candidate)
                    if metadata:
                        return {
                            "name": metadata.name,
                            "description": metadata.description,
                            "inputs_declared": [item["key"] for item in metadata.inputs],
                            "outputs_declared": [item["key"] for item in metadata.outputs],
                            "runs_using": metadata.runs_using,
                            "runs_main": metadata.runs_main,
                            "runs_post": metadata.runs_post,
                        }
            return {}

        if "@" not in uses:
            return {}
        owner_repo, ref = uses.rsplit("@", 1)
        action_def = fetch_action_definition(owner_repo, ref)
        if not action_def:
            return {}
        runs = action_def.get("runs", {}) or {}
        return {
            "name": str(action_def.get("name", owner_repo)),
            "description": str(action_def.get("description", "")),
            "inputs_declared": sorted((action_def.get("inputs", {}) or {}).keys()),
            "outputs_declared": sorted((action_def.get("outputs", {}) or {}).keys()),
            "runs_using": str(runs.get("using", "")),
            "runs_main": str(runs.get("main", "")),
            "runs_post": str(runs.get("post", "")),
        }

    def _local_action_dep(self, uses: str) -> dict[str, Any]:
        ref_type = "local"
        return {
            "uses": uses,
            "owner_repo": "",
            "ref": "",
            "ref_type": ref_type,
            "is_mutable": False,
            "depth": 0,
        }

    def _ingest_env(
        self,
        s,
        workflow_path: str,
        owner_type: str,
        owner_key: str,
        env_vars: list[ParsedEnvVar],
        job_id: str | None = None,
        step_id: str | None = None,
    ):
        for env_var in env_vars:
            s.run(
                """
                MERGE (e:EnvVar {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                SET e.value = $value,
                    e.scope = $scope,
                    e.tainted_sources = $tainted_sources
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=env_var.key,
                value=env_var.value,
                scope=env_var.scope,
                tainted_sources=env_var.tainted_sources,
            )
            self._attach_owner_edge(s, workflow_path, owner_type, owner_key, "HAS_ENV", "EnvVar", env_var.key, job_id, step_id)
            self._ingest_expressions(
                s,
                workflow_path,
                "env",
                f"{owner_key}:{env_var.key}",
                env_var.expressions,
                job_id=job_id,
                step_id=step_id,
                target_label="EnvVar",
                target_match={
                    "owner_type": owner_type,
                    "owner_key": owner_key,
                    "key": env_var.key,
                },
            )
            for source in env_var.tainted_sources:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $source})
                    WITH src
                    MATCH (e:EnvVar {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                    MERGE (src)-[:FLOWS_TO {sink: 'env'}]->(e)
                    """,
                    source=source,
                    wf_path=workflow_path,
                    owner_type=owner_type,
                    owner_key=owner_key,
                    key=env_var.key,
                )

    def _ingest_inputs(
        self,
        s,
        workflow_path: str,
        owner_type: str,
        owner_key: str,
        inputs: list[ParsedInput],
        job_id: str | None = None,
        step_id: str | None = None,
    ):
        for input_var in inputs:
            s.run(
                """
                MERGE (i:Input {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                SET i.value = $value,
                    i.tainted_sources = $tainted_sources
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=input_var.key,
                value=input_var.value,
                tainted_sources=input_var.tainted_sources,
            )
            self._attach_owner_edge(s, workflow_path, owner_type, owner_key, "HAS_INPUT", "Input", input_var.key, job_id, step_id)
            self._ingest_expressions(
                s,
                workflow_path,
                "input",
                f"{owner_key}:{input_var.key}",
                input_var.expressions,
                job_id=job_id,
                step_id=step_id,
                target_label="Input",
                target_match={
                    "owner_type": owner_type,
                    "owner_key": owner_key,
                    "key": input_var.key,
                },
            )
            for source in input_var.tainted_sources:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $source})
                    WITH src
                    MATCH (i:Input {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                    MERGE (src)-[:FLOWS_TO {sink: 'input'}]->(i)
                    """,
                    source=source,
                    wf_path=workflow_path,
                    owner_type=owner_type,
                    owner_key=owner_key,
                    key=input_var.key,
                )

    def _ingest_outputs(
        self,
        s,
        workflow_path: str,
        owner_type: str,
        owner_key: str,
        outputs: list[ParsedOutput],
        job_id: str | None = None,
        step_id: str | None = None,
    ):
        for output_var in outputs:
            s.run(
                """
                MERGE (o:Output {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                SET o.value = $value,
                    o.scope = $scope,
                    o.tainted_sources = $tainted_sources
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=output_var.key,
                value=output_var.value,
                scope=output_var.scope,
                tainted_sources=output_var.tainted_sources,
            )
            self._attach_owner_edge(s, workflow_path, owner_type, owner_key, "HAS_OUTPUT", "Output", output_var.key, job_id, step_id)
            self._ingest_expressions(
                s,
                workflow_path,
                "output",
                f"{owner_key}:{output_var.key}",
                output_var.expressions,
                job_id=job_id,
                step_id=step_id,
                target_label="Output",
                target_match={
                    "owner_type": owner_type,
                    "owner_key": owner_key,
                    "key": output_var.key,
                },
            )
            for source in output_var.tainted_sources:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $source})
                    WITH src
                    MATCH (o:Output {workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key})
                    MERGE (src)-[:FLOWS_TO {sink: 'output'}]->(o)
                    """,
                    source=source,
                    wf_path=workflow_path,
                    owner_type=owner_type,
                    owner_key=owner_key,
                    key=output_var.key,
                )

    def _attach_owner_edge(
        self,
        s,
        workflow_path: str,
        owner_type: str,
        owner_key: str,
        rel_type: str,
        target_label: str,
        key: str,
        job_id: str | None,
        step_id: str | None,
    ):
        if owner_type == "workflow":
            s.run(
                f"""
                MATCH (w:Workflow {{graph_key: $wf_path}})
                MATCH (n:{target_label} {{workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key}})
                MERGE (w)-[:{rel_type}]->(n)
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=key,
            )
        elif owner_type == "job":
            s.run(
                f"""
                MATCH (j:Job {{graph_key: $job_id}})
                MATCH (n:{target_label} {{workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key}})
                MERGE (j)-[:{rel_type}]->(n)
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=key,
                job_id=job_id,
            )
        else:
            s.run(
                f"""
                MATCH (st:Step {{graph_key: $step_id}})
                MATCH (n:{target_label} {{workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key}})
                MERGE (st)-[:{rel_type}]->(n)
                """,
                wf_path=workflow_path,
                owner_type=owner_type,
                owner_key=owner_key,
                key=key,
                job_id=job_id,
                step_id=step_id,
            )

    def _ingest_expressions(
        self,
        s,
        workflow_path: str,
        owner_type: str,
        owner_key: str,
        expressions: list[ParsedExpression],
        job_id: str | None = None,
        step_id: str | None = None,
        target_label: str | None = None,
        target_match: dict[str, Any] | None = None,
    ):
        for index, expr in enumerate(expressions):
            expr_id = f"{workflow_path}:{owner_type}:{owner_key}:{index}:{expr.raw}"
            s.run(
                """
                MERGE (e:Expression {id: $id})
                SET e.raw = $raw,
                    e.owner_type = $owner_type,
                    e.owner_key = $owner_key,
                    e.contexts = $contexts,
                    e.tainted_sources = $tainted_sources
                """,
                id=expr_id,
                raw=expr.raw,
                owner_type=owner_type,
                owner_key=owner_key,
                contexts=expr.contexts,
                tainted_sources=expr.tainted_sources,
            )

            if target_label and target_match:
                s.run(
                    f"""
                    MATCH (e:Expression {{id: $expr_id}})
                    MATCH (n:{target_label} {{workflow_path: $wf_path, owner_type: $owner_type, owner_key: $owner_key, key: $key}})
                    MERGE (n)-[:USES_EXPRESSION]->(e)
                    """,
                    expr_id=expr_id,
                    wf_path=workflow_path,
                    owner_type=target_match["owner_type"],
                    owner_key=target_match["owner_key"],
                    key=target_match["key"],
                )
            elif owner_type == "job":
                s.run(
                    """
                    MATCH (e:Expression {id: $expr_id})
                    MATCH (j:Job {graph_key: $job_id})
                    MERGE (j)-[:USES_EXPRESSION]->(e)
                    """,
                    expr_id=expr_id,
                    job_id=job_id,
                    wf_path=workflow_path,
                )
            elif owner_type == "step":
                s.run(
                    """
                    MATCH (e:Expression {id: $expr_id})
                    MATCH (st:Step {graph_key: $step_id})
                    MERGE (st)-[:USES_EXPRESSION]->(e)
                    """,
                    expr_id=expr_id,
                    step_id=step_id,
                    job_id=job_id,
                    wf_path=workflow_path,
                )

            for context in expr.contexts:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $name})
                    WITH src
                    MATCH (e:Expression {id: $expr_id})
                    MERGE (e)-[:REFERENCES]->(src)
                    """,
                    name=context,
                    expr_id=expr_id,
                )

            for source in expr.tainted_sources:
                s.run(
                    """
                    MERGE (src:ContextSource {name: $name})
                    WITH src
                    MATCH (e:Expression {id: $expr_id})
                    MERGE (src)-[:FLOWS_TO {sink: 'expression'}]->(e)
                    """,
                    name=source,
                    expr_id=expr_id,
                )

    def _ingest_step_output_dependencies(
        self,
        s,
        repo_name: str,
        wf: ParsedWorkflow,
        job: ParsedJob,
        step: ParsedStep,
    ):
        consumer_step_key = self._step_key(repo_name, wf.relative_path, job.id, step.id)
        seen: set[tuple[str, str]] = set()
        for expr in step.expressions:
            for context in expr.contexts:
                if not context.startswith("steps."):
                    continue
                parts = context.split(".")
                if len(parts) < 4 or parts[2] != "outputs":
                    continue
                producer_step_id = parts[1]
                producer_step_key = self._step_key(repo_name, wf.relative_path, job.id, producer_step_id)
                edge_key = (producer_step_key, consumer_step_key)
                if edge_key in seen:
                    continue
                seen.add(edge_key)
                s.run(
                    """
                    MATCH (producer:Step {graph_key: $producer_step_key})
                    MATCH (consumer:Step {graph_key: $consumer_step_key})
                    MERGE (consumer)-[:DEPENDS_ON_STEP_OUTPUT {context: $context}]->(producer)
                    """,
                    producer_step_key=producer_step_key,
                    consumer_step_key=consumer_step_key,
                    context=context,
                )

    def _ingest_job_output_dependencies(
        self,
        s,
        repo_name: str,
        wf: ParsedWorkflow,
        job: ParsedJob,
    ):
        consumer_job_key = self._job_key(repo_name, wf.relative_path, job.id)
        seen: set[tuple[str, str]] = set()
        for expr in job.expressions:
            for context in expr.contexts:
                if not context.startswith("needs."):
                    continue
                parts = context.split(".")
                if len(parts) < 4 or parts[2] != "outputs":
                    continue
                producer_job_id = parts[1]
                producer_job_key = self._job_key(repo_name, wf.relative_path, producer_job_id)
                edge_key = (producer_job_key, consumer_job_key)
                if edge_key in seen:
                    continue
                seen.add(edge_key)
                s.run(
                    """
                    MATCH (producer:Job {graph_key: $producer_job_key})
                    MATCH (consumer:Job {graph_key: $consumer_job_key})
                    MERGE (consumer)-[:DEPENDS_ON_JOB_OUTPUT {context: $context}]->(producer)
                    """,
                    producer_job_key=producer_job_key,
                    consumer_job_key=consumer_job_key,
                    context=context,
                )

    def ingest_tool_findings(self, findings_path: str, tool_name: str):
        with open(findings_path) as f:
            raw_data = json.load(f)

        if isinstance(raw_data, dict) and "findings" in raw_data:
            findings = raw_data["findings"]
        elif isinstance(raw_data, list):
            findings = raw_data
        else:
            findings = []

        with self.driver.session() as s:
            for finding in findings:
                location = ""
                severity = "unknown"
                rule_id = "unknown"
                description = ""
                line = 0

                if tool_name == "poutine":
                    meta = finding.get("meta", {})
                    location = meta.get("path", "")
                    line = int(meta.get("line", 0) or 0)
                    rule_id = finding.get("rule_id", "unknown")
                    if isinstance(raw_data, dict) and "rules" in raw_data and rule_id in raw_data["rules"]:
                        rule_info = raw_data["rules"][rule_id]
                        severity = rule_info.get("level", "unknown")
                        description = rule_info.get("description", "")
                elif tool_name == "zizmor":
                    locations = finding.get("locations", [])
                    if isinstance(locations, list) and locations:
                        symbolic = locations[0].get("symbolic", {})
                        concrete = locations[0].get("concrete", {}).get("location", {})
                        line = int(concrete.get("start_point", {}).get("row", 0) or 0)
                        if "key" in symbolic and "Local" in symbolic["key"]:
                            location = symbolic["key"]["Local"].get("given_path", "")
                    if location.startswith("./"):
                        location = location[2:]
                    severity = finding.get("determinations", {}).get("severity", "unknown")
                    rule_id = finding.get("ident", "unknown")
                    description = finding.get("desc", "")
                elif tool_name == "actionlint":
                    location = finding.get("filepath", "")
                    line = int(finding.get("line", 0) or 0)
                    rule_id = finding.get("kind", "unknown")
                    description = finding.get("message", "")
                else:
                    location = finding.get("location", {}).get("path", "")
                    line = int(finding.get("location", {}).get("line", 0) or 0)
                    severity = finding.get("severity", "unknown")
                    rule_id = finding.get("rule_id", finding.get("id", "unknown"))
                    description = finding.get("message", finding.get("description", ""))

                s.run(
                    """
                    MERGE (f:Finding {rule_id: $rule_id, location: $location, tool: $tool, line: $line})
                    SET f.severity = $severity,
                        f.description = $description
                    WITH f
                    MATCH (w:Workflow) WHERE w.path ENDS WITH $location
                    MERGE (w)-[:HAS_FINDING]->(f)
                    """,
                    rule_id=rule_id,
                    location=location,
                    tool=tool_name,
                    line=line,
                    severity=severity,
                    description=description,
                )
