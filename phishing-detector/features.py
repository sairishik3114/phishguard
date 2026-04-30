import re
import tldextract

SUSPICIOUS_KEYWORDS = [
    'login', 'secure', 'verify', 'update', 'bank',
    'account', 'confirm', 'signin', 'password', 'free',
    'lucky', 'bonus', 'ebayisapi', 'webscr', 'cmd',
    'suspend', 'unusual', 'alert', 'limited', 'restore'
]

SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co',
    'ow.ly', 'is.gd', 'buff.ly', 'adf.ly', 'rb.gy',
    'shorte.st', 'clck.ru', 'cutt.ly'
]

SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq',
    '.xyz', '.top', '.club', '.work', '.click',
    '.online', '.site', '.tech', '.live'
]

FEATURE_NAMES = [
    'url_length', 'domain_length', 'has_ip_address', 'has_at_symbol',
    'has_double_slash', 'has_prefix_suffix', 'num_dots', 'num_subdomains',
    'has_https', 'has_suspicious_keywords', 'digit_ratio',
    'special_char_count', 'is_shortened', 'suspicious_tld', 'path_length'
]

FEATURE_LABELS = {
    'has_ip_address':          'Uses IP address instead of domain name',
    'has_at_symbol':           'Contains @ symbol (redirect trick)',
    'has_double_slash':        'Contains double-slash redirect',
    'has_prefix_suffix':       'Domain uses hyphens (e.g. paypal-secure.com)',
    'has_suspicious_keywords': 'Contains suspicious keywords (login, verify, secure...)',
    'is_shortened':            'Uses a URL shortener to hide destination',
    'suspicious_tld':          'Uses a suspicious top-level domain (.tk, .xyz...)',
    'url_length':              'Unusually long URL',
    'num_dots':                'Excessive dots (subdomain abuse)',
    'digit_ratio':             'High ratio of digits in URL',
    'special_char_count':      'Excessive special characters',
}


def extract_features(url: str) -> dict:
    url = url.strip().lower()
    if not url.startswith('http'):
        url = 'http://' + url

    extracted = tldextract.extract(url)
    domain    = extracted.domain
    subdomain = extracted.subdomain
    full_dom  = extracted.registered_domain or ""
    suffix    = '.' + extracted.suffix if extracted.suffix else ''

    features = {
        'url_length':               len(url),
        'domain_length':            len(full_dom),
        'has_ip_address':           1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0,
        'has_at_symbol':            1 if '@' in url else 0,
        'has_double_slash':         1 if url.rfind('//') > 7 else 0,
        'has_prefix_suffix':        1 if '-' in domain else 0,
        'num_dots':                 url.count('.'),
        'num_subdomains':           len(subdomain.split('.')) if subdomain else 0,
        'has_https':                1 if url.startswith('https') else 0,
        'has_suspicious_keywords':  1 if any(k in url for k in SUSPICIOUS_KEYWORDS) else 0,
        'digit_ratio':              round(sum(c.isdigit() for c in url) / len(url), 4) if url else 0,
        'special_char_count':       sum(url.count(c) for c in ['%', '=', '?', '&', '#']),
        'is_shortened':             1 if any(s in url for s in SHORTENERS) else 0,
        'suspicious_tld':           1 if any(suffix == t or f'{t}/' in url for t in SUSPICIOUS_TLDS) else 0,
        'path_length':              len(url.split('/', 3)[-1]) if '/' in url[8:] else 0,
    }

    return features


def get_triggered_reasons(features: dict) -> list:
    reasons = []
    for key, label in FEATURE_LABELS.items():
        val = features.get(key, 0)
        if key == 'url_length' and val > 54:
            reasons.append(label)
        elif key == 'num_dots' and val > 4:
            reasons.append(label)
        elif key == 'digit_ratio' and val > 0.15:
            reasons.append(label)
        elif key == 'special_char_count' and val > 3:
            reasons.append(label)
        elif key not in ('url_length', 'num_dots', 'digit_ratio', 'special_char_count') and val == 1:
            reasons.append(label)
    return reasons
