# Optional Windows x64 tools

Executables are intentionally not stored in this repository. GitHub secret scanning rejected compiled binaries because embedded strings matched secret patterns. For 12 pinned Go tools, use `scripts/install-go-adapters.ps1`; for the Python adapters, use `scripts/install-python-adapters.ps1`. Install remaining tools from their official upstream releases, verify published checksums when provided, and place executables on `PATH`.

| Tool | Upstream project | Upstream license notice |
| --- | --- | --- |
| Amass | [owasp-amass/amass](https://github.com/owasp-amass/amass) | [Apache-2.0](../licenses/Amass.txt) |
| Assetfinder | [tomnomnom/assetfinder](https://github.com/tomnomnom/assetfinder) | [MIT](../licenses/Assetfinder.txt) |
| dnsx | [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) | [MIT](../licenses/DNSx.txt) |
| feroxbuster | [epi052/feroxbuster](https://github.com/epi052/feroxbuster) | [MIT](../licenses/Feroxbuster.txt) |
| ffuf | [ffuf/ffuf](https://github.com/ffuf/ffuf) | [MIT](../licenses/FFUF.txt) |
| Findomain | [Findomain/Findomain](https://github.com/Findomain/Findomain) | [GPL-3.0](../licenses/Findomain.txt) |
| gau | [lc/gau](https://github.com/lc/gau) | [MIT](../licenses/GAU.txt) |
| Gobuster | [OJ/gobuster](https://github.com/OJ/gobuster) | [Apache-2.0](../licenses/Gobuster.txt) |
| GoSpider | [jaeles-project/gospider](https://github.com/jaeles-project/gospider) | [MIT](../licenses/GoSpider.txt) |
| Hakrawler | [hakluke/hakrawler](https://github.com/hakluke/hakrawler) | [GPL-3.0](../licenses/Hakrawler.txt) |
| ProjectDiscovery httpx | [projectdiscovery/httpx](https://github.com/projectdiscovery/httpx) | [MIT](../licenses/Httpx.txt) |
| Katana | [projectdiscovery/katana](https://github.com/projectdiscovery/katana) | [MIT](../licenses/Katana.txt) |
| sslscan | [rbsec/sslscan](https://github.com/rbsec/sslscan) | [GPL-3.0](../licenses/SSLScan.txt) |
| Subfinder | [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) | [MIT](../licenses/Subfinder.txt) |
| tlsx | [projectdiscovery/tlsx](https://github.com/projectdiscovery/tlsx) | [MIT](../licenses/TLSx.txt) |

The `waybackurls` adapter is also optional; its upstream repository currently does not publish a license.
