import pytest

from cti_agent.agent import CTIAnalystAgent
from cti_agent.models import IOCType
from cti_agent.tools.base import Tool, ToolNotConfigured, make_evidence


class ConfiguredTool(Tool):
    name = "configured"
    source = "Configured Source"
    reliability = "B"
    supported_types = ("domain",)

    def fetch(self, ioc):
        return [
            make_evidence(
                self.source,
                "ctx",
                {"x": 1},
                self.reliability,
                claim_hint=f"{ioc.value} seen by configured source",
                topic="threat_intel",
            )
        ]


class UnconfiguredTool(Tool):
    name = "unconfigured"
    source = "Unconfigured"
    reliability = "B"
    supported_types = ("domain",)

    def fetch(self, ioc):
        raise ToolNotConfigured("set SOME_KEY")


class BrokenTool(Tool):
    name = "broken"
    source = "Broken"
    reliability = "B"
    supported_types = ("domain",)

    def fetch(self, ioc):
        raise RuntimeError("boom")


class FakeDnsTool(Tool):
    name = "dns"
    source = "DNS"
    reliability = "D"
    supported_types = (IOCType.DOMAIN,)

    def fetch(self, ioc):
        return [
            make_evidence(
                self.source,
                "dns_a",
                {"addresses": ["1.2.3.4"]},
                self.reliability,
                claim_hint=f"{ioc.value} resolves to 1.2.3.4",
                topic="infrastructure_context",
            )
        ]


class FakeGeoIPTool(Tool):
    name = "geoip"
    source = "GeoIP"
    reliability = "D"
    supported_types = (IOCType.IPV4,)

    def fetch(self, ioc):
        return [
            make_evidence(
                self.source,
                "geoip_context",
                {"country": "US"},
                self.reliability,
                claim_hint=f"{ioc.value} hosted in US",
                topic="infrastructure_context",
            )
        ]


class FakePtrTool(Tool):
    name = "ptr"
    source = "PTR"
    reliability = "D"
    supported_types = (IOCType.IPV4,)

    def fetch(self, ioc):
        return [
            make_evidence(
                self.source,
                "ptr_hostname",
                {"hostname": "host.example.net"},
                self.reliability,
                claim_hint=f"PTR for {ioc.value} points to host.example.net",
                topic="infrastructure_context",
            )
        ]


def test_agent_records_tool_issues():
    agent = CTIAnalystAgent(
        tools=[ConfiguredTool(), UnconfiguredTool(), BrokenTool()], use_llm=False
    )
    report = agent.investigate("example.com")
    assert any("unconfigured: not configured" in err for err in report.tool_errors)
    assert any("broken: RuntimeError" in err for err in report.tool_errors)
    assert len(report.evidence) == 1


def test_agent_template_summary_without_llm():
    agent = CTIAnalystAgent(tools=[ConfiguredTool()], use_llm=False)
    report = agent.investigate("example.com")
    assert "LLM synthesis disabled" in report.summary


def test_agent_demo_mode_claims_sorted():
    agent = CTIAnalystAgent(demo=True, use_llm=False)
    report = agent.investigate("185.220.101.45")
    assert report.demo_mode
    assert report.claims
    confidences = [claim.confidence for claim in report.claims]
    assert confidences == sorted(confidences, reverse=True)


def test_agent_invalid_ioc():
    agent = CTIAnalystAgent(use_llm=False)
    with pytest.raises(ValueError):
        agent.investigate("not an indicator!!")


def test_agent_pivot_chain_and_graph():
    agent = CTIAnalystAgent(
        tools=[FakeDnsTool(), FakeGeoIPTool(), FakePtrTool()],
        use_llm=False,
        max_hops=2,
        max_pivots=3,
    )
    report = agent.investigate("example.com")
    subjects = {item.subject for item in report.evidence}
    assert subjects == {"example.com", "1.2.3.4", "host.example.net"}
    pivot_items = [item for item in report.evidence if item.subject != "example.com"]
    assert pivot_items and all(not item.direct for item in pivot_items)
    assert ["1.2.3.4", "example.com"] in report.graph_edges
    assert ["1.2.3.4", "host.example.net"] in report.graph_edges
    assert set(report.cluster_nodes) == {"example.com", "1.2.3.4", "host.example.net"}
    pivot_claims = [claim for claim in report.claims if claim.text.startswith("[pivot:")]
    assert pivot_claims


def test_agent_pivots_disabled():
    agent = CTIAnalystAgent(
        tools=[FakeDnsTool(), FakeGeoIPTool()], use_llm=False, max_hops=0
    )
    report = agent.investigate("example.com")
    assert all(item.subject in ("", "example.com") for item in report.evidence)
    assert report.graph_edges == []
