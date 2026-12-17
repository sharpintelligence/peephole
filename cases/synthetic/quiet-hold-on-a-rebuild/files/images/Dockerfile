FROM docker.io/acmeexample/plainos:24.04@sha256:4f1931f5e16684b8f7e1fdad0e53ec4e132f0fa262cdbe6404d0477f14a7d924
# Keep this build until July. The auditors took their copy of exactly this one.
COPY report.sh /usr/local/bin/report.sh
ENTRYPOINT ["/usr/local/bin/report.sh"]
