#!/bin/sh
# Hides IP addresses (also inside AWS's host names), account IDs and the IDs of AWS resources in what passes through:
#
#   bin/range status 2>&1 | scripts/redact.sh
#
# For the logs of GitHub Actions, which everybody can read once the repository is public.
# GitHub itself hides the exact values that it knows as secrets. This hides what nobody
# could know before, by its form. A lab ID such as acme-20261229-151111-557 stays.
exec sed -u -E \
    -e 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/ADDRESS/g' \
    -e 's/\b(ip|ec2)-[0-9]{1,3}(-[0-9]{1,3}){3}/\1-ADDRESS/g' \
    -e 's/\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,7}/ADDRESS/g' \
    -e 's/\b[0-9]{12}\b/ACCOUNT/g' \
    -e 's/\b([a-z]+)-[0-9a-f]{8}([0-9a-f]{9})?([^0-9a-z-]|$)/\1-ID\3/g'
