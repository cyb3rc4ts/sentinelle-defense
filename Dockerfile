# Server only: the agent belongs on the host, next to its log and its firewall.
FROM python:3.12-slim
WORKDIR /src
COPY pyproject.toml README.md ./
COPY defense defense
RUN pip install --no-cache-dir . && useradd --system sentinelle \
    && mkdir /data && chown sentinelle /data
USER sentinelle
VOLUME /data
EXPOSE 8443 8444
HEALTHCHECK CMD ["python", "-c", "import socket, ssl; ssl._create_unverified_context().wrap_socket(socket.create_connection(('127.0.0.1', 8443), 3)).close()"]
ENTRYPOINT ["defense"]
CMD ["server", "--db", "/data/defense.db", "--keys", "/config/keys.json", \
     "--host", "0.0.0.0", "--dashboard-host", "0.0.0.0", \
     "--cert", "/config/cert.pem", "--tls-key", "/config/key.pem"]
