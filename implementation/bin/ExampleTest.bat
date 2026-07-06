@echo off
setlocal

set COMMAND="verify"

echo ### LTV/JWS SIG-B verify
call ./LtvJwsTool %COMMAND% ..\\..\\examples\\sig-b.json "%1"

echo ### LTV/JWS SIG-T verify
call ./LtvJwsTool %COMMAND% ..\\..\\examples\\sig-t.json "%1"

echo ### LTV/JWS Chained SIG verify
call ./LtvJwsTool %COMMAND% ..\\..\\examples\\sig-chained.json "%1"
