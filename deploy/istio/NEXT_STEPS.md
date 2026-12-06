# Next steps

1. Check the config: pquantproxy check -config pq-guard/pquantproxy.yaml

2. Start it: pquantproxy run -config pq-guard/pquantproxy.yaml

3. Run pquantproxy in the cluster (the Helm chart, or a Deployment and a Service named pquantproxy in namespace pquantproxy on port 9191).

4. Add the extension provider from istio-meshconfig.yaml to your mesh config (istioctl install -f, or the istio ConfigMap).

5. Edit the selector in istio-authorizationpolicy.yaml to match your app's pods, then: kubectl apply -f istio-authorizationpolicy.yaml

6. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pquantproxy enforce -config pq-guard/pquantproxy.yaml -route app

