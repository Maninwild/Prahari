"""Scores prioritize review; baseline ML is never block eligible."""
from .schemas import CATEGORIES
VERSION = 'hybrid-1.1'
REVIEW_THRESHOLD = 30
ML_REVIEW_THRESHOLD = 50
PHISHING_BLOCK_THRESHOLD = 99


def decide(findings, coverage, uncertain=False, demo_strict=False, phishing_block=None):
    scores = {c: None for c in CATEGORIES}
    for c in CATEGORIES:
        detector = 'phishing' if c == 'phishing' else 'request_ml'
        if coverage.get(detector) == 'complete' or c != 'phishing' and coverage.get('rules') == 'complete': scores[c] = 0.0
    for finding in findings:
        scores[finding.category] = max(scores[finding.category] or 0, finding.score)
    values = [v for v in scores.values() if v is not None]
    risk = round(max(values), 2) if values else None
    reasons = []
    degraded = any(v in ('error', 'partial') for v in coverage.values())
    # Explicit local demo profile only. Never a claim of validated production blocking.
    if demo_strict and any(f.evidence_kind == 'rule' and f.rule_id in ('PRH-002', 'PRH-004', 'PRH-006', 'PRH-009', 'PRH-010', 'PRH-011') for f in findings):
        return 'Block', risk, scores, ['Protection policy matched a blocking rule. Enforcement depends on the connected application.']
    # v2.1: optional phishing block for very high-confidence URL scores (Protect only).
    threshold = PHISHING_BLOCK_THRESHOLD if phishing_block is None else phishing_block
    if demo_strict and threshold and any(f.detector == 'phishing' and f.score >= threshold for f in findings):
        return 'Block', risk, scores, [f'Phishing model score is at or above the {threshold}% Protect block threshold.']
    rule_hit = any(f.evidence_kind == 'rule' for f in findings)
    ml_attack = any(f.evidence_kind == 'model' and f.detector == 'request_ml' and f.score >= ML_REVIEW_THRESHOLD for f in findings)
    phishing_risk = any(f.detector == 'phishing' and f.score >= REVIEW_THRESHOLD for f in findings)
    if degraded: reasons.append('Required analysis is incomplete.')
    # v2.1: weak ML scores alone no longer trigger Review. Review needs a rule match,
    # a confident ML attack score, a phishing score over threshold, or an uncertain
    # prediction that still leans towards an attack class.
    if rule_hit: reasons.append('A detection rule matched.')
    if ml_attack: reasons.append(f'Request model attack score is at or above {ML_REVIEW_THRESHOLD}%.')
    if phishing_risk: reasons.append('Phishing score exceeds the provisional review threshold.')
    if uncertain == 'attack': reasons.append('Request model prediction is ambiguous and leans towards an attack class.')
    if reasons or risk is None:
        return 'Review', risk, scores, reasons or ['No supported analysis completed.']
    return 'Allow', risk, scores, ['No rule matched and no model score exceeded its review threshold; this is not proof of safety.']
