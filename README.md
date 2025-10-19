# Basic SQL Injection (SQLi) Form Scanner

## Description

This project is a Python-based security tool designed to detect a critical web vulnerability: **SQL Injection (SQLi)**. The script automatically crawls a given URL, detects all HTML forms (`<form>`), and attempts to submit them using a classic `' OR '1'='1` payload.

By analyzing the server's response, the tool can determine if a form is vulnerable to this type of injection. A successful injection attempt bypasses authentication or validation checks by manipulating the backend SQL query.

This tool combines the `requests` library (for managing HTTP sessions and cookies) with `BeautifulSoup` (for parsing HTML forms).

## Features

* **Session Management:** Uses a `requests.Session` to maintain cookies, which is critical for testing authenticated forms.
* **Form Discovery:** Automatically finds all `<form>` elements on a page using `BeautifulSoup`.
* **Input Detection:** Intelligently parses form details, including the `action` URL, `method` (POST/GET), and all `input` fields.
* **Payload Injection:** Injects the classic `' OR '1'='1` payload into `text` and `password` fields.
* **Vulnerability Check:** Detects vulnerabilities by checking the response page for common error messages. The *absence* of an error indicates a potential success.

## How to Use

1.  **Prerequisites:** This tool requires several external libraries. You must install them first.
    ```bash
    pip install requests beautifulsoup4 lxml
    ```

2.  **Run the Script:** Open your terminal, navigate to the project directory, and execute the script. The target URL is currently hard-coded in the script for safety.
    ```bash
    python sqli_scanner.py
    ```

3.  **Analyze the Output:** The script will print its progress as it finds and tests each form on the target page. If a vulnerability is found, it will be clearly marked.

## Example Usage and Output

*(Testing against the intentionally vulnerable site `testphp.vulnweb.com`)*

--- SQL Injection Scanner Started --- Target: http://testphp.vulnweb.com/login.php

[+] Scanning forms on http://testphp.vulnweb.com/login.php... [+] Found 1 form(s). [+] Testing form submitting to: http://testphp.vulnweb.com/userinfo.php (Method: post)...

[!!!] VULNERABILITY DETECTED [!!!] Target URL (Form Action): http://testphp.vulnweb.com/userinfo.php Payload Used: ' OR '1'='1 Data Sent: {'uname': "' OR '1'='1", 'pass': "' OR '1'='1", 'login': 'Login'}

--- Scan Finished ---


## Disclaimer

⚠️ **FOR EDUCATIONAL AND AUTHORIZED USE ONLY.** ⚠️

This tool is a proof-of-concept designed to demonstrate how SQL Injection vulnerabilities work and how they can be detected. It is **not** intended for malicious use.

**Do NOT use this script on any website or system without explicit, written permission from the owner.** Unauthorized scanning or attacking of websites is illegal and strictly prohibited.

The target `http://testphp.vulnweb.com` is a well-known, intentionally vulnerable website provided for the sole purpose of testing security tools like this one. It is a safe and legal target.