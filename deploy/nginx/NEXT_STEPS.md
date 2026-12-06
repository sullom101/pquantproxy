# Next steps

1. Check the config: pquantproxy check -config pq-guard/pquantproxy.yaml

2. Start it: pquantproxy run -config pq-guard/pquantproxy.yaml

3. Merge nginx-pquantproxy.conf into the server block for api.example.com. The header buffers (16k) fit the largest post-quantum token; NGINX's default of 8k does not.

4. Reload NGINX: nginx -t && nginx -s reload

5. NGINX's auth_request sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path.

6. The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://127.0.0.1:9090, and when monitor passes stay at 0, switch it on with: pquantproxy enforce -config pq-guard/pquantproxy.yaml -route app

