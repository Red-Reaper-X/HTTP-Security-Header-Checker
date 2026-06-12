import requests

def analyze_headers(url):
    # Dictionary containing weights, full names, and beginner-friendly recommendations
    headers_config = {
        "Strict-Transport-Security": {
            "name": "HTTP Strict Transport Security (HSTS)",
            "rec": "Enforces HTTPS connections. Recommendation: Add 'max-age=31536000; includeSubDomains'.",
            "points": 20
        },
        "Content-Security-Policy": {
            "name": "Content Security Policy (CSP)",
            "rec": "Prevents XSS attacks. Recommendation: Define trusted resource locations (e.g., default-src 'self').",
            "points": 30
        },
        "X-Frame-Options": {
            "name": "X-Frame-Options (Clickjacking Protection)",
            "rec": "Prevents framing attacks. Recommendation: Set value to 'DENY' or 'SAMEORIGIN'.",
            "points": 15
        },
        "X-Content-Type-Options": {
            "name": "X-Content-Type-Options (MIME Sniffing)",
            "rec": "Prevents text/html execution drops. Recommendation: Set value strictly to 'nosniff'.",
            "points": 15
        },
        "Permissions-Policy": {
            "name": "Permissions-Policy",
            "rec": "Controls browser features. Recommendation: Explicitly disable unused hardware features like geolocation/camera.",
            "points": 20
        }
    }
    
    # Auto-format simple inputs to fully qualified URLs
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
        
    try:
        # Request with a 10 second timeout limit
        response = requests.get(url, timeout=10)
        score = 0
        max_score = 100
        print(f"\n" + "="*60)
        print(f" SCAN REPORT FOR: {url}")
        print("="*60)
        
        for header, info in headers_config.items():
            if header in response.headers:
                score += info['points']
                print(f"[+] FOUND:   {header} (+{info['points']} pts)")
            else:
                print(f"[-] MISSING: {header}")
                print(f"    💡 Recommendation: {info['rec']}")
        
        # Determine human-readable risk rating based on points scored
        rating = "Excellent" if score >= 80 else "Medium Risk" if score >= 50 else "High Risk Vulnerability"
        print(f"\n🛡️ FINAL SECURITY SCORE: {score}/{max_score} ({rating})")
        
    except Exception as e:
        print(f"[-] Network Error Scanning {url}: {e}")

def main():
    print("=== Welcome to Multi-URL Security Header Analyzer ===")
    # Allows a beginner user to input targets split by commas 
    urls_input = input("Enter target URLs separated by commas: ")
    url_list = [u.strip() for u in urls_input.split(",") if u.strip()]
    
    for target in url_list:
        analyze_headers(target)

if __name__ == "__main__":
    main()
