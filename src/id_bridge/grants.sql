-- Data rights for the app role in every schema ZITADEL created (run as the owner role, after
-- `zitadel setup`). vps-infra's create-project.sql covers only `public`; ZITADEL keeps its
-- tables in adminapi, auth, cache, eventstore, logstore, projections, queue, system.
-- The app role gets no DDL. Default privileges cover tables a later `setup` (an upgrade) adds.
-- The role name comes from the setting `id.app_role` (id_bridge.migrate sets it).
DO $$
DECLARE
    app text := coalesce(nullif(current_setting('id.app_role', true), ''), 'id_app');
    s record;
BEGIN
    FOR s IN
        SELECT nspname FROM pg_namespace
        WHERE pg_get_userbyid(nspowner) = current_user
          AND nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema'
    LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', s.nspname, app);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %I TO %I', s.nspname, app);
        EXECUTE format('GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %I TO %I', s.nspname, app);
        EXECUTE format('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %I TO %I', s.nspname, app);
    END LOOP;
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
                   current_user, app);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO %I',
                   current_user, app);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I GRANT EXECUTE ON FUNCTIONS TO %I', current_user, app);
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I GRANT USAGE ON SCHEMAS TO %I', current_user, app);
END
$$;
