# Next steps

1. Check the config: pqproxy check -config pq-guard/pqproxy.yaml

2. Start it: pqproxy run -config pq-guard/pqproxy.yaml

3. Merge envoy-ext-authz.yaml into your Envoy config: the pqproxy cluster under static_resources.clusters, and the ext_authz filter before the router filter of the listener for api.example.com.

4. Keep failure_mode_allow: false. Set it to true only while every route is in monitor mode, if you prefer traffic to flow when pqproxy is down.

5. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pqproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pqproxy enforce -config pq-guard/pqproxy.yaml -route app

