import re
import tldextract

def extract_features(url):
    features = []

    # 1. Using IP Address
    features.append(1 if re.match(r'\d+\.\d+\.\d+\.\d+', url) else -1)

    # 2. Long URL
    length = len(url)
    if length < 54: features.append(1)
    elif length <= 75: features.append(0)
    else: features.append(-1)

    # 3. Short URL
    shorteners = ['bit.ly','goo.gl','tinyurl','ow.ly','t.co']
    features.append(-1 if any(s in url for s in shorteners) else 1)

    # 4. Symbol @
    features.append(-1 if '@' in url else 1)

    # 5. Redirecting //
    features.append(-1 if url.rfind('//') > 7 else 1)

    # 6. Prefix/Suffix -
    ext = tldextract.extract(url)
    features.append(-1 if '-' in ext.domain else 1)

    # 7. Subdomains
    subdomains = ext.subdomain.count('.') + 1 if ext.subdomain else 0
    if subdomains == 1: features.append(1)
    elif subdomains == 2: features.append(0)
    else: features.append(-1)

    # 8. HTTPS
    features.append(1 if url.startswith('https') else -1)

    # 9. Domain Registration Length (unknown = suspicious)
    features.append(-1)

    # 10. Favicon (unknown = safe assumption)
    features.append(1)

    # 11. Non Standard Port
    features.append(-1 if re.search(r':\d{4,5}', url) else 1)

    # 12. HTTPS in Domain URL
    features.append(-1 if 'https' in ext.domain.lower() else 1)

    # 13. Request URL
    features.append(1)

    # 14. Anchor URL
    features.append(1)

    # 15. Links in Script Tags
    features.append(1)

    # 16. Server Form Handler
    features.append(1)

    # 17. Info Email
    features.append(-1 if 'mailto:' in url else 1)

    # 18. Abnormal URL
    features.append(-1 if ext.domain not in url else 1)

    # 19. Website Forwarding
    features.append(1)

    # 20. Status Bar Customization
    features.append(1)

    # 21. Disable Right Click
    features.append(1)

    # 22. Popup Window
    features.append(1)

    # 23. Iframe Redirection
    features.append(1)

    # 24. Age of Domain
    features.append(-1)

    # 25. DNS Recording
    features.append(-1)

    # 26. Website Traffic
    features.append(0)

    # 27. Page Rank
    features.append(-1)

    # 28. Google Index
    features.append(1)

    # 29. Links Pointing to Page
    features.append(0)

    # 30. Stats Report
    features.append(1)

    return features