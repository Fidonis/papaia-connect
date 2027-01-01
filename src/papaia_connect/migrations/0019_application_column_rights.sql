-- The registry changes one column of an application, the assertion format. Tenant and
-- client id are a new application, never a change, so the service role may not write them.
REVOKE UPDATE ON m365_applications FROM connect_app;
GRANT UPDATE (assertion_format) ON m365_applications TO connect_app;
