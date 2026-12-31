FROM python:3.13-slim
COPY mock_op_connect.py /mock/mock_op_connect.py
EXPOSE 8080
CMD ["python", "-u", "/mock/mock_op_connect.py"]
HEALTHCHECK --interval=3s --timeout=3s --retries=20 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/__mock/health', timeout=2)"
