def score_rules(features):
    score = 0
    if features.get('spf_result') != 'pass':
        score += 30
    if features.get('dkim_result') != 'pass':
        score += 20
    if features.get('from_rp_match') == 0:
        score += 20
    if features.get('mismatched_link_count', 0) > 0:
        score += 20
    if features.get('received_ip_count', 0) > 6:
        score += 5
    if features.get('link_count', 0) > 3:
        score += 5
    return score

def classify_by_rules(features, threshold=50):
    s = score_rules(features)
    label = 'spoofed' if s >= threshold else 'legit'
    return {'score': s, 'label': label}
