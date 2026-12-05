# Next steps

1. Check the config: pqproxy check -config pq-guard/pqproxy.yaml

2. Start it: pqproxy run -config pq-guard/pqproxy.yaml

3. Add traefik-pqproxy.yaml to Traefik's dynamic configuration (file provider), and list the middlewares pqproxy, strip-countersig on the router for api.example.com, in that order.

4. Traefik's forwardAuth sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path.

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pqproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pqproxy enforce -config pq-guard/pqproxy.yaml -route app

