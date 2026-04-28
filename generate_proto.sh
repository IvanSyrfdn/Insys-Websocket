#!/bin/bash
# generate_proto.sh — jalankan dari root folder siem-dashboard/

set -e

PROTO_FILE="proto/siem.proto"
OUT_DIR="backend/generated"

echo ">>> Generating gRPC Python code dari $PROTO_FILE ..."

python -m grpc_tools.protoc \
  -I./proto \
  --python_out=./$OUT_DIR \
  --grpc_python_out=./$OUT_DIR \
  $PROTO_FILE

# Buat __init__.py supaya bisa di-import sebagai package
touch $OUT_DIR/__init__.py
touch backend/__init__.py
touch agent/__init__.py

# Fix import path di siem_pb2_grpc.py
# grpc_tools generate: "import siem_pb2 as siem__pb2"
# kita perlu:          "from backend.generated import siem_pb2 as siem__pb2"
sed -i 's/^import siem_pb2 as siem__pb2/from backend.generated import siem_pb2 as siem__pb2/' \
  ./$OUT_DIR/siem_pb2_grpc.py

echo ""
echo ">>> Done! File generated di $OUT_DIR/:"
ls -la $OUT_DIR/
echo ""
echo ">>> Cek import fix di siem_pb2_grpc.py:"
grep "siem_pb2" ./$OUT_DIR/siem_pb2_grpc.py | head -3
