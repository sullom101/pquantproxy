# Next steps

1. Check the config: pquantproxy check -config pq-guard/pquantproxy.yaml

2. Start it: pquantproxy run -config pq-guard/pquantproxy.yaml

3. Run pquantproxy in the cluster (the Helm chart, or a Deployment and a Service named pquantproxy in namespace pquantproxy on port 9191).

4. Add the extension provider from istio-meshconfig.yaml to your mesh config (istioctl install -f, or the istio ConfigMap).

5. Edit the selector in istio-authorizationpolicy.yaml to match your app's pods, then: kubectl apply -f istio-authorizationpolicy.yaml

6. failOpen in istio-meshconfig.yaml is true: while the guard only monitors, requests pass if no guard answers, so a guard outage cannot stop logins. Set it to false before you enforce anything; if it stays true, unsigned logins pass whenever the guards are down. pquantproxy check says which value your config needs.

7. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090. When an IdP's monitor passes stay at 0, enforce it with:

    pquantproxy enforce -config pq-guard/pquantproxy.yaml -idp corp

Or enforce everything on this route at once: pquantproxy enforce -config pq-guard/pquantproxy.yaml -route app

8. Decisions go to /var/log/pquantproxy/decisions.jsonl (the guard creates it, and its folder). Turn them into an evidence report with: pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' -config pq-guard/pquantproxy.yaml -out evidence.html

