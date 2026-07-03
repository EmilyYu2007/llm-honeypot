#!/bin/bash
set -e
cd /usr/local
if [ ! -d go ]; then
  echo 'Downloading Go 1.22.12...'
  curl -L -o go1.22.12.linux-amd64.tar.gz https://golang.google.cn/dl/go1.22.12.linux-amd64.tar.gz
  tar -xzf go1.22.12.linux-amd64.tar.gz
  rm go1.22.12.linux-amd64.tar.gz
fi
export PATH=/usr/local/go/bin:$PATH
go version
mkdir -p /root/gopath
cd /mnt/d/专利报告/galah
export GOPATH=/root/gopath
export GOPROXY=https://goproxy.cn,direct
export CGO_ENABLED=1
rm -f galah-linux
echo 'Building galah...'
go build -o galah-linux ./cmd/galah
echo 'Build done'
ls -la galah-linux
file galah-linux
