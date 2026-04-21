#!/bin/bash

# CA private key
openssl genrsa -out ca-key.pem 2048

# CA certificate
openssl req -x509 -new -nodes -key ca-key.pem -sha256 -days 365 \
  -out ca-cert.pem \
  -subj "/C=US/ST=Test/L=Test/O=TestCA/CN=Test CA"

# Server private key
openssl genrsa -out server-key.pem 2048

# Server CSR (certificate signing request)
openssl req -new -key server-key.pem -out server.csr \
  -subj "/C=US/ST=Test/L=Test/O=TestServer/CN=localhost"

# Sign server certificate with CA
openssl x509 -req -in server.csr -CA ca-cert.pem -CAkey ca-key.pem \
  -CAcreateserial -out server-cert.pem -days 365 -sha256

# Client private key
openssl genrsa -out client-key.pem 2048

# Client CSR
openssl req -new -key client-key.pem -out client.csr \
  -subj "/C=US/ST=Test/L=Test/O=TestClient/CN=client"

# Sign client certificate with CA
openssl x509 -req -in client.csr -CA ca-cert.pem -CAkey ca-key.pem \
  -CAcreateserial -out client-cert.pem -days 365 -sha256
