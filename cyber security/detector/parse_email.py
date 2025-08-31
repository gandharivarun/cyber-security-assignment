from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
import re

def load_eml_bytes(eml_bytes):
    msg = BytesParser(policy=policy.default).parsebytes(eml_bytes)
    return msg

def get_header(msg, name):
    return msg.get(name, '')

def extract_addresses(msg):
    from_addr = parseaddr(msg.get('From', ''))[1].lower()
    return_path = parseaddr(msg.get('Return-Path', ''))[1].lower()
    reply_to = parseaddr(msg.get('Reply-To', ''))[1].lower()
    return from_addr, return_path, reply_to

def extract_received_ips(msg):
    received = msg.get_all('Received', []) or []
    ips = []
    ip_regex = re.compile(r'\[?(\d{1,3}(?:\.\d{1,3}){3})\]?')
    for r in received:
        m = ip_regex.search(r)
        if m:
            ips.append(m.group(1))
    return ips

def extract_links_and_body(msg):
    body = ''
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == 'text/plain':
                try:
                    body += part.get_content()
                except:
                    pass
    else:
        try:
            body = msg.get_content()
        except:
            body = ''
    url_regex = re.compile(r'https?://[^\s<>"]+')
    links = url_regex.findall(body or '')
    return links, body
