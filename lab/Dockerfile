FROM python:3.11-slim@sha256:a3ab0b966bc4e91546a033e22093cb840908979487a9fc0e6e38295747e49ac0
WORKDIR /app
COPY lagebild/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY lagebild lagebild
COPY config/demo config/demo
COPY lab/run-demo.sh .
RUN useradd -u 10001 lab && mkdir /data && chown lab /data
USER lab
ENV LAGEBILD_CONFIG=/app/config/demo PYTHONUNBUFFERED=1
CMD ["sh", "run-demo.sh"]
