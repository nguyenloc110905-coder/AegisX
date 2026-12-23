"""Failure isolation with fake helper sessions; never a native acceptance substitute."""
import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
import pytest
from aegisx_agent.realtime import coordinator as co
from aegisx_agent.realtime.credentials import CredentialCoverageStatus
from aegisx_agent.realtime.normalization import ClockAnchor
from aegisx_agent.local_store import LocalStoreError
from aegisx_agent.local_types import CoverageGapCategory, RecoveryMode

def coordinator(mode=co.RealtimeMode.AUTO):
    store=SimpleNamespace(open_gap=AsyncMock(),close_gap=AsyncMock(),enqueue_batch=AsyncMock())
    target=co.ProcessTelemetryCoordinator(mode=mode,source_factory=AsyncMock(),store=store,
        snapshot_provider=AsyncMock(),external_device_id='component-fixture',
        clock_anchor=ClockAnchor(0,datetime(2026,12,23,tzinfo=UTC)))
    return target,store

@pytest.mark.parametrize('mode',[co.RealtimeMode.AUTO,co.RealtimeMode.REQUIRED])
@pytest.mark.parametrize('error,category',[
    (co.HelperProtocolError('invalid frame'),CoverageGapCategory.HELPER_PROTOCOL_ERROR),
    (LocalStoreError('disk unavailable'),CoverageGapCategory.STORAGE_WRITE_FAILURE),
    (PermissionError('denied'),CoverageGapCategory.REALTIME_PERMISSION_DENIED),
    (OSError('spawn unavailable'),CoverageGapCategory.REALTIME_START_FAILURE),
    (ValueError('bad startup'),CoverageGapCategory.REALTIME_START_FAILURE),
    (co._CoverageFailureError(CoverageGapCategory.RING_BUFFER_LOSS,3),CoverageGapCategory.RING_BUFFER_LOSS),
])
async def test_failed_start_has_explicit_gap_and_obeys_required_mode(mode,error,category):
    target,store=coordinator(mode);stop=asyncio.Event()
    target._source_factory.side_effect=error
    async def fallback(event):event.set()
    target._run_fallback_until_retry=AsyncMock(side_effect=fallback)
    if mode is co.RealtimeMode.REQUIRED:
        with pytest.raises(co.RealtimeRequiredError):await target.run(stop)
        target._run_fallback_until_retry.assert_not_awaited()
    else:
        await target.run(stop)
        target._run_fallback_until_retry.assert_awaited_once_with(stop)
    assert store.open_gap.await_args.args==(category,3 if category is CoverageGapCategory.RING_BUFFER_LOSS else None)

@pytest.mark.parametrize('error',[co.HelperProtocolError('bad frame'),LocalStoreError('disk failed'),co._CoverageFailureError(CoverageGapCategory.HELPER_DISCONNECTED,None)])
async def test_started_session_is_stopped_before_fallback(error):
    target,store=coordinator();stop=asyncio.Event();source=object()
    target._source_factory.return_value=source
    target._run_session=AsyncMock(side_effect=error)
    target._stop_source=AsyncMock()
    async def fallback(event):
        target._stop_source.assert_awaited_once_with(source)
        event.set()
    target._run_fallback_until_retry=AsyncMock(side_effect=fallback)
    await target.run(stop)
    target._stop_source.assert_awaited_once_with(source)

async def test_disabled_coordinator_never_opens_helper():
    target,_=coordinator(co.RealtimeMode.OFF)
    await target.run(asyncio.Event())
    target._source_factory.assert_not_awaited()
    assert target.status.state is co.RealtimeState.DISABLED

def coverage(state='active',reason=None,lost=0):
    return CredentialCoverageStatus(state=state,reason=reason,produced=lost,consumed=0,lost=lost,
        capture_errors=0,last_credential_sequence=0,ring_size=1048576)

@pytest.mark.parametrize('reason',['unsupported','permission_denied','start_failure','capture_failure','record_loss'])
async def test_repeated_failure_does_not_duplicate_gap_but_new_loss_is_counted(reason):
    target,store=coordinator()
    status=coverage('failed' if reason in {'capture_failure','record_loss'} else 'unavailable',reason,2 if reason=='record_loss' else 0)
    await target._apply_credential_coverage(status)
    await target._apply_credential_coverage(status)
    store.open_gap.assert_awaited_once_with(co.CREDENTIAL_GAPS[reason],2 if reason=='record_loss' else None)
    if reason=='record_loss':
        await target._apply_credential_coverage(coverage('failed',reason,5))
        assert store.open_gap.await_args.args==(co.CREDENTIAL_GAPS[reason],3)
    await target._apply_credential_coverage(coverage(),recover=False)
    store.close_gap.assert_not_awaited()
    await target._apply_credential_coverage(coverage())
    expected=len(co.CREDENTIAL_GAPS)
    assert store.close_gap.await_count==expected
    await target._apply_credential_coverage(coverage())
    assert store.close_gap.await_count==expected
    assert target.status.credentials.state=='active'

async def test_pending_evidence_is_retained_until_durable_write_succeeds():
    target,store=coordinator();event=object();target._pending_credential=event
    store.enqueue_batch.side_effect=LocalStoreError('disk full')
    with pytest.raises(LocalStoreError):await target._flush_pending_credential()
    assert target._pending_credential is event
    store.enqueue_batch.side_effect=None
    await target._flush_pending_credential()
    assert target._pending_credential is None
    store.enqueue_batch.assert_awaited_with([event])

async def test_gap_write_failure_does_not_break_fallback():
    target,store=coordinator();store.open_gap.side_effect=LocalStoreError('sqlite unavailable')
    await target._safe_open_gap(CoverageGapCategory.STORAGE_WRITE_FAILURE,None)
    store.open_gap.assert_awaited_once()

async def test_shutdown_tolerates_gap_close_failure():
    target,store=coordinator();target._credential_status=coverage()
    store.close_gap.side_effect=LocalStoreError('shutdown disk error')
    stop=asyncio.Event();stop.set()
    await target.run(stop)
    store.close_gap.assert_awaited_once()

async def test_cancellation_is_not_converted_to_polling_success():
    target,_=coordinator();target._source_factory.side_effect=asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):await target.run(asyncio.Event())

