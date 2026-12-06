from sqlalchemy import delete, desc, select, update
from sqlalchemy.orm import Session

from app.models import Assessment, AssessmentJob, Asset, RemediationTask
from app.services.audit import record_audit_event


def add_assessment_result(
    db: Session,
    result: dict,
    asset: Asset | None,
    max_records: int,
) -> Assessment:
    """Add assessment evidence and its audit event without committing the transaction."""
    item = Assessment(
        asset_id=asset.id if asset else None,
        target=result["target"],
        status=result["status"],
        score=result["score"],
        risk_level=result["risk_level"],
        findings=result["findings"],
        evidence={
            **result["evidence"],
            "risk_explanation": result["risk_explanation"],
        },
    )
    db.add(item)
    db.flush()
    db.add(
        record_audit_event(
            db,
            event_type="assessment.completed",
            subject=result["target"],
            details=(
                f"assessment_id={item.id}; asset_id={item.asset_id or 'unregistered'}; "
                f"score={result['score']}; findings={len(result['findings'])}"
            ),
        )
    )
    excess_ids = db.scalars(
        select(Assessment.id)
        .where(
            Assessment.tenant_id == item.tenant_id,
            Assessment.id != item.id,
            Assessment.id.not_in(select(RemediationTask.assessment_id)),
        )
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
        .offset(max_records - 1)
    ).all()
    if excess_ids:
        # Explicitly unlink completed job references before deleting pruned
        # assessments so the composite tenant FK (NO ACTION) cannot fail on
        # PostgreSQL regardless of constraint-trigger evaluation order.
        db.execute(
            update(AssessmentJob)
            .where(AssessmentJob.assessment_id.in_(excess_ids))
            .values(assessment_id=None)
        )
        db.execute(delete(Assessment).where(Assessment.id.in_(excess_ids)))
    return item
