from flask import Flask, render_template, request, jsonify
import pickle
import sys
import os
import re
import csv
import io
import requests
import urllib3
from bs4 import BeautifulSoup
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from features.extract_features import extract_features
from database.db import init_db, save_result, get_history, get_stats

app = Flask(__name__)

# Load trained model once at startup
with open('model/phishing_model.pkl', 'rb') as f:
    model = pickle.load(f)

init_db()


# =================================================================
#  HELPERS
# =================================================================

# Well-known sites. Random-looking paths on these (product IDs,
# video IDs, article slugs) are normal, so path rules skip them.
TRUSTED_DOMAINS = (
    'google.com', 'youtube.com', 'github.com', 'amazon.com',
    'wikipedia.org', 'microsoft.com', 'apple.com', 'claude.ai',
    'deepseek.com', 'bbc.com', 'linkedin.com', 'facebook.com',
    'twitter.com', 'instagram.com', 'stackoverflow.com',
)


def is_trusted(domain):
    return any(domain == d or domain.endswith('.' + d) for d in TRUSTED_DOMAINS)


def looks_random(segment):
    """
    True if a path segment looks like random gibberish instead of a
    real word. Real words have a normal share of vowels and short
    runs of consonants. Gibberish like 'fphtrlbkzo' does not.
    """
    letters = re.sub(r'[^a-z]', '', segment.lower())
    if len(letters) < 8:
        return False
    vowels = sum(1 for c in letters if c in 'aeiou')
    ratio = vowels / len(letters)
    runs = re.findall(r'[^aeiou]+', letters)
    longest = max((len(r) for r in runs), default=0)
    return ratio <= 0.2 or longest >= 6


# =================================================================
#  RULE-BASED CHECKS
# =================================================================

def rule_based_checks(url):
    """
    Check URL structure for obvious phishing patterns.
    Returns (is_phishing, reasons_list)
    """
    is_phishing = False
    reasons = []

    parts       = url.split('/')
    domain_part = parts[2] if len(parts) > 2 else ''
    domain_only = domain_part.split(':')[0].lower()
    path_full   = '/'.join(parts[3:]) if len(parts) > 3 else ''
    last_seg    = parts[-1].split('?')[0].split('#')[0]
    trusted     = is_trusted(domain_only)

    # Rule 1: IP address in URL
    if re.match(r'https?://\d+\.\d+\.\d+\.\d+', url):
        is_phishing = True
        reasons.append("Contains IP address instead of a domain name")

    # Rule 2: @ symbol in URL
    if '@' in url:
        is_phishing = True
        reasons.append("Contains @ symbol, which hides the real destination")

    # Rule 3: Multiple suspicious keywords
    suspicious_words = [
        'verify', 'login', 'bank', 'secure', 'account',
        'update', 'confirm', 'paypal', 'password', 'credential',
        'signin', 'validate', 'urgent', 'suspended', 'billing',
        'ebay', 'amazon', 'apple', 'microsoft', 'netflix'
    ]
    found = [w for w in suspicious_words if w in url.lower()]
    if len(found) >= 2 and not trusted:
        is_phishing = True
        reasons.append("Multiple suspicious keywords: " + ", ".join(found))

    # Rule 4: Random gibberish lowercase path (e.g. /fphtrlbkzo)
    if (not trusted and len(last_seg) >= 8 and last_seg.isalpha()
            and last_seg.islower() and looks_random(last_seg)):
        is_phishing = True
        reasons.append("Random-character path detected, a common phishing pattern")

    # Rule 5: Random mixed letter+number path (e.g. /Y65VZc4A6CfSdvmjsnuU)
    if (not trusted and len(last_seg) >= 10 and last_seg.isalnum()
            and not last_seg.isdigit() and not last_seg.isalpha()):
        is_phishing = True
        reasons.append("Random alphanumeric path detected, a common phishing link pattern")

    # Rule 6: /content/ followed by a random-looking path (PhishTank pattern)
    if (not trusted and 'content' in path_full.lower()
            and re.search(r'[a-z]{8,}$', path_full) and looks_random(last_seg)):
        is_phishing = True
        reasons.append("Suspicious /content/random-path pattern detected")

    # Rule 7: Suspicious domain extensions
    susp_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz',
                 '.top', '.click', '.loan', '.work', '.party', '.pw',
                 '.lat', '.cfd', '.casa', '.qpon', '.pro', '.shop', '.club']
    if any(domain_only.endswith(tld) for tld in susp_tlds):
        is_phishing = True
        reasons.append("Suspicious domain extension: ." + domain_only.split('.')[-1])

    # Rule 8: Too many dashes in domain
    if domain_only.count('-') >= 2:
        is_phishing = True
        reasons.append("Multiple dashes in domain name, mimicking real sites")

    # Rule 9: Very long URL
    if len(url) > 200:
        is_phishing = True
        reasons.append("Extremely long URL, used to hide the true destination")

    # Rule 10: Double slash redirect (ignore the one after http:)
    if url.count('//') > 1:
        is_phishing = True
        reasons.append("Double slash redirect detected in URL")

    # Rule 11: URL shortener
    shorteners = ['bit.ly', 'goo.gl', 'tinyurl.com', 'ow.ly',
                  't.co', 'is.gd', 'buff.ly', 'adf.ly', 'cutt.ly']
    if any(s in domain_only for s in shorteners):
        is_phishing = True
        reasons.append("URL shortener used, which hides the true destination")

    # Rule 12: Letters followed by a long number in the domain (acces462705.pro)
    if re.search(r'[a-z]+\d{4,}', domain_only):
        is_phishing = True
        reasons.append("Domain contains a suspicious letter+number pattern")

    # Rule 13: Form platforms often abused for phishing (warning only)
    form_platforms = ['forms.zohopublic', 'docs.google.com/forms',
                      'forms.office.com', 'typeform.com', 'jotform.com']
    if any(p in url.lower() for p in form_platforms) and not is_phishing:
        reasons.append("Hosted on a form platform. Verify this is a trusted form before entering data")

    return is_phishing, reasons


# =================================================================
#  CONTENT-BASED CHECKS
# =================================================================

def content_based_checks(url):
    """
    Fetch the webpage and analyze its content for phishing signs.
    Returns (is_phishing, reasons_list)
    """
    is_phishing = False
    reasons = []

    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                          'AppleWebKit/537.36 (KHTML, like Gecko) '
                          'Chrome/120.0.0.0 Safari/537.36'
        }
        resp = requests.get(url, timeout=5, headers=headers,
                            allow_redirects=True, verify=False)

        final_url = resp.url
        if final_url != url:
            parsed_orig  = urlparse(url)
            parsed_final = urlparse(final_url)
            if parsed_orig.netloc != parsed_final.netloc:
                is_phishing = True
                reasons.append("Redirects to a completely different domain: "
                               + parsed_final.netloc)

        soup = BeautifulSoup(resp.text, 'html.parser')
        page_text = soup.get_text().lower()
        title = soup.title.string.lower() if soup.title and soup.title.string else ''

        forms    = soup.find_all('form')
        inputs   = soup.find_all('input')
        pw_input = [i for i in inputs if i.get('type') == 'password']
        if pw_input and len(forms) > 0:
            is_phishing = True
            reasons.append("Page contains a login form with a password field")

        big_brands = ['paypal', 'facebook', 'google', 'amazon', 'apple',
                      'microsoft', 'netflix', 'instagram', 'twitter',
                      'bank', 'ebay', 'dropbox', 'linkedin']
        domain_part = urlparse(url).netloc.lower()
        for brand in big_brands:
            if brand in page_text and brand not in domain_part:
                is_phishing = True
                reasons.append(
                    f"Page mentions '{brand}' but the domain is unrelated, "
                    "a classic impersonation attack"
                )
                break

        urgency_phrases = [
            'your account has been suspended',
            'verify your account immediately',
            'your account will be closed',
            'confirm your identity',
            'unusual activity detected',
            'update your payment',
            'click here to verify',
            'limited time',
            'act now',
        ]
        for phrase in urgency_phrases:
            if phrase in page_text:
                is_phishing = True
                reasons.append(f"Urgency phrase found: \"{phrase}\"")
                break

        for brand in big_brands:
            if brand in title and brand not in domain_part:
                is_phishing = True
                reasons.append(f"Page title mentions '{brand}' but the domain is unrelated")
                break

        for form in forms:
            action = form.get('action', '')
            if action and action.startswith('http'):
                form_domain = urlparse(action).netloc
                if form_domain and form_domain != domain_part:
                    is_phishing = True
                    reasons.append("Form submits data to an external domain")
                    break

    except requests.exceptions.SSLError:
        reasons.append("SSL certificate error, site may be unsafe")
    except requests.exceptions.ConnectionError:
        reasons.append("Could not connect to website, it may be taken down")
    except requests.exceptions.Timeout:
        reasons.append("Website took too long to respond")
    except Exception:
        pass

    return is_phishing, reasons


# =================================================================
#  MAIN SCAN PIPELINE
# =================================================================

def scan_url(url, check_content=True):
    """
    Full 3-layer pipeline:
      1. ML model on 30 URL features
      2. Rule-based URL override
      3. Optional website content analysis
    """
    if not url.startswith('http'):
        url = 'http://' + url

    feats       = extract_features(url)
    prediction  = model.predict([feats])[0]
    probability = model.predict_proba([feats])[0]

    if prediction == 1:
        ml_result = 'Legitimate'
        ml_conf   = probability[1] * 100
        ml_risk   = 'Low' if ml_conf > 80 else 'Medium'
    else:
        ml_result = 'Phishing'
        ml_conf   = probability[0] * 100
        ml_risk   = 'High' if ml_conf > 80 else 'Medium'

    rule_phish, rule_reasons = rule_based_checks(url)

    content_phish   = False
    content_reasons = []
    if check_content:
        content_phish, content_reasons = content_based_checks(url)

    all_reasons = rule_reasons + content_reasons

    if rule_phish or content_phish:
        final_result = 'Phishing'
        final_risk   = 'High'
        final_conf   = 95.0
    elif ml_result == 'Phishing':
        final_result = 'Phishing'
        final_risk   = ml_risk
        final_conf   = ml_conf
        if not all_reasons:
            all_reasons.append("URL structure matches known phishing patterns")
    else:
        final_result = 'Legitimate'
        final_risk   = ml_risk
        final_conf   = ml_conf

    save_result(url, final_result, final_risk)

    return {
        'url':        url,
        'result':     final_result,
        'risk_level': final_risk,
        'confidence': round(final_conf, 2),
        'reasons':    all_reasons,
        'ml_result':  ml_result,
    }


# =================================================================
#  FLASK ROUTES
# =================================================================

@app.route('/')
def home():
    history = get_history()
    stats   = get_stats()
    return render_template('index.html', history=history, stats=stats)


@app.route('/predict', methods=['POST'])
def predict():
    url = request.json.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'})
    check_content = request.json.get('check_content', True)
    try:
        return jsonify(scan_url(url, check_content=check_content))
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/bulk', methods=['POST'])
def bulk_scan():
    results = []

    if 'file' in request.files and request.files['file'].filename:
        f      = request.files['file']
        stream = io.StringIO(f.stream.read().decode('utf-8', errors='ignore'))
        reader = csv.DictReader(stream)
        urls   = [
            row.get('url') or row.get('URL') or list(row.values())[0]
            for row in reader if any(row.values())
        ]
    else:
        text = request.form.get('text', '')
        urls = [u.strip() for u in text.splitlines() if u.strip()]

    if not urls:
        return jsonify({'error': 'No URLs found.'}), 400
    if len(urls) > 200:
        return jsonify({'error': 'Maximum 200 URLs per batch.'}), 400

    # Bulk scan skips content check for speed
    for url in urls:
        try:
            results.append(scan_url(url, check_content=False))
        except Exception as e:
            results.append({
                'url': url, 'result': 'Error',
                'risk_level': '-', 'confidence': 0,
                'reasons': [str(e)]
            })

    summary = {
        'total':      len(results),
        'phishing':   sum(1 for r in results if r['result'] == 'Phishing'),
        'legitimate': sum(1 for r in results if r['result'] == 'Legitimate'),
    }
    return jsonify({'results': results, 'summary': summary})


@app.route('/stats')
def stats():
    return jsonify(get_stats())


@app.route('/history')
def history():
    return jsonify(get_history())


# =================================================================
if __name__ == '__main__':
    app.run(debug=False)