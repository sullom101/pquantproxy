# Next steps

1. Check the config: pquantproxy check -config pq-guard/pquantproxy.yaml

2. Start it: pquantproxy run -config pq-guard/pquantproxy.yaml

3. Merge Caddyfile.pquantproxy into your Caddyfile (replace app:8000 with the app's address), then: caddy reload

4. Caddy's forward_auth sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path.

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pquantproxy enforce -config pq-guard/pquantproxy.yaml -route app

