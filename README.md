# Price Manipulation Hunter

**Price Manipulation Hunter** is a Burp Suite extension built with the official **Montoya API** designed to detect Business Logic vulnerabilities related to price, quantity, and parameter tampering across web applications and APIs.

## Key Features

* **Dual Testing Modes:**
  * **Mutation Mode:** Automatically identifies sensitive parameters (`price`, `amount`, `total`, `cost`, `fee`, `discount`, `payable`, `qty`, `quantity`, `count`) and tests boundary values (`1`, `0.01`, `0`, `-100` for prices; `0`, `-1`, `-100`, `0.01` for quantities).
  * **Hidden Parameter Injection (Mass Assignment Check):** When direct pricing parameters are absent, the extension injects common pricing fields (`price`, `amount`, `total`) directly into the request structure.
* **Multi-Format Support:** Natively parses and manipulates URL query parameters, `application/x-www-form-urlencoded` bodies, `multipart/form-data` boundaries, and nested JSON objects/arrays.
* **Smart Redirect Following & Session Persistence:** Automatically follows `301/302/303/307/308` redirects (up to 3 hops) while preserving session cookies and capturing newly issued `Set-Cookie` headers to inspect the final landing response.
* **Baseline Differential Analysis:** Sends an unmodified baseline request first and compares final status codes and response lengths to minimize false positives, alongside built-in rate-limit (`HTTP 429`) detection.
* **Interactive UI:** Includes a dedicated Burp Suite tab with a sortable results table and side-by-side native Montoya `HttpRequestEditor` and `HttpResponseEditor` panels.

## Installation

### From BApp Store (Pending Review)
Once published, install directly via **Extensions > BApp Store > Price Manipulation Hunter**.

### Manual Installation
1. Download `PriceHunterPro-1.0.0.jar` from the [Releases](https://github.com/rootlayer/Price-Manipulation-Hunter/releases) page.
2. Open Burp Suite and navigate to **Extensions > Installed > Add**.
3. Set **Extension type** to `Java` and select the downloaded `.jar` file.

## Building from Source

```bash
gradle jar

The compiled fat JAR will be generated in build/libs/PriceHunterPro-1.0.0.jar.
Usage

    Right-click any HTTP request in Proxy, Repeater, or Target.

    Select Extensions > Price Manipulation Hunter > Hunt Price Manipulation (Montoya Pro).

    Switch to the Price Hunter tab to review results and inspect tampered requests alongside final followed responses.

Disclaimer

This tool is intended strictly for authorized security testing and educational purposes. Always obtain explicit written permission before testing any target application.
