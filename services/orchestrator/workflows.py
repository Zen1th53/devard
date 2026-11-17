"""Deterministic orchestration. History contains run IDs and statuses, never source."""

from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy


@workflow.defn
class ScanWorkflow:
    @workflow.run
    async def run(self, run_id: str) -> str:
        for _ in range(100):
            status = await workflow.execute_activity(
                "advance_scan",
                run_id,
                result_type=str,
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=RetryPolicy(maximum_interval=timedelta(seconds=30)),
            )
            if status in {"completed", "partial", "failed", "cancelled", "timed_out"}:
                return status
            await workflow.sleep(5)
        workflow.continue_as_new(run_id)
