#!/bin/bash
# usage: linux_tests.sh <repo>
cd "$1"; v=0.12.0-beta.4
S=server/packages/m5/$v/linux-x64; C=client/packages/m5/$v/linux-x64
SL=$S/lib/libsshhs_server.so.1; CL=$C/lib/libsshhs_client.so.1
rc=0
t() { n=$1; shift; if timeout 300 "$@" >"/tmp/ci-$n.log" 2>&1; then echo "PASS $n"; else echo "FAIL $n ($?)"; tail -n 6 "/tmp/ci-$n.log"; rc=1; fi; }
P="${PY:-python3} -B"
t abi_surface $P tests/abi_surface.py --client $CL --server $SL
t server_banner $P tests/login_server_banner.py --library $CL
t key_import $P tests/m3_key_import.py
t audit_examples $P tests/audit_examples.py
t host_identity $P tests/m3_host_identity.py --library $SL
t user_certificate $P tests/m3_user_certificate.py --library $SL
t review $P tests/m4_review.py --client $CL --server $SL --openssh --slow
t interactive $P tests/m4_interactive.py
t parallel_exec $P tests/m4_parallel_exec.py
t account_sessions $P tests/m4_account_sessions.py
t sftp_accounts $P tests/m4_sftp_accounts.py --file-operations
t directory_cancel $P tests/m4_directory_cancel.py
t sftp_pipeline $P tests/sftp_pipeline.py
t sftp_client $P tests/sftp_client.py --library $CL --driver $C/examples/hotstone-sk-client.py
t sftp_subsystem $P tests/sftp_subsystem.py --library $SL --driver $S/examples/hotstone-testserver.py
t forward $P tests/m5_forward.py
t agents $P tests/m5_agents.py
t agent_protocol $P tests/m5_agent_protocol.py
t tcp_forward $P tests/tcp_forward.py --library $SL
t agent_forward $P tests/agent_forward.py --library $SL --client-library $CL
t login_channel $P tests/login_channel.py
exit $rc
