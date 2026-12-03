import pytest
from agent_host import Triage
from pydantic import ValidationError


@pytest.mark.parametrize(
    "name, summary, expected",
    [
        (
            "Clean summary",
            "The scan detected missing security headers.",
            "The scan detected missing security headers."
        ),
        (
            "Duplicated JSON",
            "The scan detected missing security headers."
            "','notes':[],'next_steps':['Review findings']}{",
            "The scan detected missing security headers."
        ),
        (
            "Extra whitespace",
            "   Security findings require review.   ",
            "Security findings require review."
        ),
    ],
)
def test_summary(name, summary, expected):
    result = Triage.model_validate({
        "summary": summary,
        "notes": [],
        "next_steps": ["Review security findings."]
    })

    assert result.summary == expected
    assert result.notes == []
    assert result.next_steps == ["Review security findings."]


def test_empty_summary_rejected():
    with pytest.raises(ValidationError):
        Triage.model_validate({
            "summary": "",
            "notes": [],
            "next_steps": []
        })
