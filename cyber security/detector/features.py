from .parse_email import load_eml_bytes, extract_addresses, extract_received_ips, extract_links_and_body, get_header
from urllib.parse import urlparse
import tldextract
import re

def parse_auth_results(ar_header):
    res = {'spf': None, 'dkim': None, 'dmarc': None}
    if not ar_header:
        return res
    spf = re.search(r'spf=(\w+)', ar_header)
    dkim = re.search(r'dkim=(\w+)', ar_header)
    dmarc = re.search(r'dmarc=(\w+)', ar_header)
    if spf: res['spf'] = spf.group(1).lower()
    if dkim: res['dkim'] = dkim.group(1).lower()
    if dmarc: res['dmarc'] = dmarc.group(1).lower()
    return res

def extract_features_from_bytes(eml_bytes):
    msg = load_eml_bytes(eml_bytes)
    from_addr, return_path, reply_to = extract_addresses(msg)
    from_domain = from_addr.split('@')[-1] if '@' in from_addr else ''
    rp_domain = return_path.split('@')[-1] if '@' in return_path else ''
    auth = parse_auth_results(get_header(msg, 'Authentication-Results'))
    ips = extract_received_ips(msg)
    links, body = extract_links_and_body(msg)
    link_domains = []
    for u in links:
        try:
            netloc = urlparse(u).netloc
            rd = tldextract.extract(netloc).registered_domain
            link_domains.append(rd)
        except:
            link_domains.append('')
    mismatched_links = sum(1 for d in link_domains if d and d != from_domain)
    features = {
        'from_addr': from_addr,
        'from_domain': from_domain,
        'return_path': return_path,
        'rp_domain': rp_domain,
        'from_rp_match': int(from_domain == rp_domain and from_domain != ''),
        'spf_result': auth['spf'] or 'none',
        'dkim_result': auth['dkim'] or 'none',
        'dmarc_result': auth['dmarc'] or 'none',
        'received_ip_count': len(ips),
        'first_received_ip': ips[0] if ips else '',
        'has_dkim_signature': int(bool(get_header(msg, 'DKIM-Signature'))),
        'link_count': len(links),
        'mismatched_link_count': mismatched_links,
        'body_length': len(body or ''),
    }
    return features
