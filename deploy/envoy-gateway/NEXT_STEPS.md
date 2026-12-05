# Next steps

1. Check the config: pqproxy check -config pq-guard/pqproxy.yaml

2. Start it: pqproxy run -config pq-guard/pqproxy.yaml

3. Run pqproxy in the cluster (the Helm chart, or a Deployment and a Service named pqproxy on port 9191) in the namespace of your HTTPRoute.

4. Edit targetRefs in envoy-gateway-securitypolicy.yaml to name your HTTPRoute, then: kubectl apply -f envoy-gateway-securitypolicy.yaml

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pqproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pqproxy enforce -config pq-guard/pqproxy.yaml -route app

