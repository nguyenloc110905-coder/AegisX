from aegisx_api.correlation.engine import CorrelationEngine
from aegisx_api.correlation.registry import CorrelationRegistry
from aegisx_api.correlation.strategies.host_attack_chain import HostAttackChainStrategy


def create_default_correlation_engine() -> CorrelationEngine:
    return CorrelationEngine(CorrelationRegistry([HostAttackChainStrategy()]))
