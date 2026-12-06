# Next steps

1. Check the config: pquantproxy check -config /etc/pquantproxy/guard/pquantproxy.yaml

2. Start it: pquantproxy run -config /etc/pquantproxy/guard/pquantproxy.yaml

3. Send traffic for the app to this proxy (it listens on :8443) instead of straight to http://127.0.0.1:3000, and make sure the app itself is not reachable from outside.

4. Before real traffic, replace the self-signed certificate: set cert and key under tls.certificates to your real ones.

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pquantproxy enforce -config /etc/pquantproxy/guard/pquantproxy.yaml -route app

