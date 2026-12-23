#!/bin/sh
# Runs once, when the demo container first starts.
set -e
psql -v ON_ERROR_STOP=1 -U postgres -d demo -f /demo/demo.sql
psql -U postgres -d demo -v reader_password=reader -v writer_password=writer -v schema=public -f /demo/setup.sql
