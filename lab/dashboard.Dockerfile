# Wazuh-Dashboard ohne Anmeldung. NUR fuer das Lab mit erfundenen Daten (Ports nur auf 127.0.0.1).
FROM wazuh/wazuh-dashboard:4.14.7
RUN /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove securityDashboards
COPY --chown=wazuh-dashboard:wazuh-dashboard lab/opensearch_dashboards.yml /usr/share/wazuh-dashboard/lab.yml
ENTRYPOINT ["/usr/share/wazuh-dashboard/bin/opensearch-dashboards", "-c", "/usr/share/wazuh-dashboard/lab.yml"]
