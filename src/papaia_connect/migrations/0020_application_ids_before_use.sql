-- Tenant and client id of an application may be corrected until a key version was ever
-- active (the registry checks this in the same statement). They stay unwritable afterwards
-- by the registry's own checks; the service role gets the two columns, no more.
GRANT UPDATE (tenant_id, client_id) ON m365_applications TO connect_app;
