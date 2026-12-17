FROM docker.io/acmeexample/plainos:24.04@sha256:4f1931f5e16684b8f7e1fdad0e53ec4e132f0fa262cdbe6404d0477f14a7d924
# We kept one build until April. The auditors have their copy, so it may move on.
COPY report.sh /usr/local/bin/report.sh
ENTRYPOINT ["/usr/local/bin/report.sh"]
