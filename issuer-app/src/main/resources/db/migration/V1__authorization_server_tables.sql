-- Spring Security authorization server tables, adapted for PostgreSQL and H2:
-- token value columns hold AuthKit HMAC digests (short strings), never raw tokens,
-- and the JSON columns are large varchars that work the same on both databases.

CREATE TABLE oauth2_registered_client (
    id                            varchar(100)  NOT NULL PRIMARY KEY,
    client_id                     varchar(100)  NOT NULL UNIQUE,
    client_id_issued_at           timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret                 varchar(200)  DEFAULT NULL,
    client_secret_expires_at      timestamp with time zone DEFAULT NULL,
    client_name                   varchar(200)  NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types     varchar(1000) NOT NULL,
    redirect_uris                 varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris     varchar(1000) DEFAULT NULL,
    scopes                        varchar(1000) NOT NULL,
    client_settings               varchar(2000) NOT NULL,
    token_settings                varchar(2000) NOT NULL
);

CREATE TABLE oauth2_authorization (
    id                            varchar(100)   NOT NULL PRIMARY KEY,
    registered_client_id          varchar(100)   NOT NULL,
    principal_name                varchar(200)   NOT NULL,
    authorization_grant_type      varchar(100)   NOT NULL,
    authorized_scopes             varchar(1000)  DEFAULT NULL,
    attributes                    varchar(65535) DEFAULT NULL,
    state                         varchar(500)   DEFAULT NULL,
    authorization_code_value      varchar(200)   DEFAULT NULL,
    authorization_code_issued_at  timestamp with time zone DEFAULT NULL,
    authorization_code_expires_at timestamp with time zone DEFAULT NULL,
    authorization_code_metadata   varchar(65535) DEFAULT NULL,
    access_token_value            varchar(200)   DEFAULT NULL,
    access_token_issued_at        timestamp with time zone DEFAULT NULL,
    access_token_expires_at       timestamp with time zone DEFAULT NULL,
    access_token_metadata         varchar(65535) DEFAULT NULL,
    access_token_type             varchar(100)   DEFAULT NULL,
    access_token_scopes           varchar(1000)  DEFAULT NULL,
    oidc_id_token_value           varchar(200)   DEFAULT NULL,
    oidc_id_token_issued_at       timestamp with time zone DEFAULT NULL,
    oidc_id_token_expires_at      timestamp with time zone DEFAULT NULL,
    oidc_id_token_metadata        varchar(65535) DEFAULT NULL,
    refresh_token_value           varchar(200)   DEFAULT NULL,
    refresh_token_issued_at       timestamp with time zone DEFAULT NULL,
    refresh_token_expires_at      timestamp with time zone DEFAULT NULL,
    refresh_token_metadata        varchar(65535) DEFAULT NULL,
    user_code_value               varchar(200)   DEFAULT NULL,
    user_code_issued_at           timestamp with time zone DEFAULT NULL,
    user_code_expires_at          timestamp with time zone DEFAULT NULL,
    user_code_metadata            varchar(65535) DEFAULT NULL,
    device_code_value             varchar(200)   DEFAULT NULL,
    device_code_issued_at         timestamp with time zone DEFAULT NULL,
    device_code_expires_at        timestamp with time zone DEFAULT NULL,
    device_code_metadata          varchar(65535) DEFAULT NULL
);

CREATE INDEX oauth2_authorization_code_idx ON oauth2_authorization (authorization_code_value);
CREATE INDEX oauth2_authorization_access_idx ON oauth2_authorization (access_token_value);
CREATE INDEX oauth2_authorization_refresh_idx ON oauth2_authorization (refresh_token_value);
CREATE INDEX oauth2_authorization_id_token_idx ON oauth2_authorization (oidc_id_token_value);
CREATE INDEX oauth2_authorization_state_idx ON oauth2_authorization (state);
