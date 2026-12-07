# Next steps

1. Check the config: pquantproxy check -config /etc/pquantproxy/guard/pquantproxy.yaml

2. Start it: pquantproxy run -config /etc/pquantproxy/guard/pquantproxy.yaml

3. Send traffic for the app to this proxy (it listens on :8443) instead of straight to http://127.0.0.1:3000, and make sure the app itself is not reachable from outside.

4. Before real traffic, replace the self-signed certificate: set cert and key under tls.certificates to your real ones.

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090. When an IdP's monitor passes stay at 0, enforce it with:

    pquantproxy enforce -config /etc/pquantproxy/guard/pquantproxy.yaml -idp corp

Or enforce everything on this route at once: pquantproxy enforce -config /etc/pquantproxy/guard/pquantproxy.yaml -route app

6. Decisions go to /var/log/pquantproxy/decisions.jsonl (the guard creates it, and its folder). Turn them into an evidence report with: pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' -config /etc/pquantproxy/guard/pquantproxy.yaml -out evidence.html

