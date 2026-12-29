FROM python:3.15-alpine
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN apk upgrade --no-cache \
 && pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
 && pip uninstall -y setuptools \
 && pip check \
 && pip uninstall -y pip \
 && python -c "import shutil, sysconfig; from pathlib import Path; shutil.rmtree(Path(sysconfig.get_path('stdlib')) / 'ensurepip', ignore_errors=True)" \
 && addgroup -g 10001 iam && adduser -D -H -u 10001 -G iam iam \
 && mkdir /data && chown 10001:10001 /data
COPY iam /app/iam
USER 10001:10001
ENTRYPOINT ["python", "-m", "iam"]
CMD ["serve"]
