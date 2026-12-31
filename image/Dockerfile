FROM python:3.13-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --chmod=644 app /app
RUN chmod 755 /app /app/detectors && printf '#!/bin/sh\nexec python3 /app/cli.py "$@"\n' > /usr/local/bin/scanner && chmod 755 /usr/local/bin/scanner
ARG VERSION=dev
ENV VERSION=$VERSION
USER 99:100
HEALTHCHECK --interval=1m --start-period=1m CMD [ -n "$(find /tmp/alive -mmin -10)" ]
CMD ["python3", "/app/watch.py"]
