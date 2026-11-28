# Secure version: current, minimal base image
FROM python:3.13-alpine
WORKDIR /app
COPY app.py .
# the app only uses the standard library: remove pip/setuptools, which bring their own
# vulnerable vendored packages (urllib3, msgpack) that the scanner reported as HIGH
RUN python -m pip uninstall -y pip setuptools 2>/dev/null; \
    rm -rf /usr/local/lib/python3.13/site-packages/pip* /usr/local/lib/python3.13/site-packages/setuptools* \
 && adduser -D -u 10001 app
USER app
EXPOSE 8000
CMD ["python", "app.py"]
