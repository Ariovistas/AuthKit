-- AuthKit 1.0: second factors, recovery codes, signing keys, client policy, consent,
-- two-person approvals and rate-limit buckets. Works on PostgreSQL 16 and H2 (PostgreSQL mode).

ALTER TABLE account ADD COLUMN last_login_at timestamp with time zone DEFAULT NULL;
ALTER TABLE account ADD COLUMN password_changed_at timestamp with time zone DEFAULT NULL;

-- One authenticator app per account (plan C006). The seed is AES-GCM ciphertext (e1:...), never plain.
CREATE TABLE totp_credential (
    account_id      varchar(36)  NOT NULL PRIMARY KEY REFERENCES account (id),
    status          varchar(16)  NOT NULL,
    seed_ciphertext varchar(400) NOT NULL,
    last_step       bigint       NOT NULL,
    created_at      timestamp with time zone NOT NULL,
    confirmed_at    timestamp with time zone DEFAULT NULL,
    CONSTRAINT totp_status_ck CHECK (status IN ('PENDING', 'ACTIVE'))
);

-- Single-use recovery codes (plan C007), stored as keyed digests.
CREATE TABLE recovery_code (
    code_digest varchar(100) NOT NULL PRIMARY KEY,
    account_id  varchar(36)  NOT NULL REFERENCES account (id),
    batch_id    varchar(36)  NOT NULL,
    created_at  timestamp with time zone NOT NULL,
    used_at     timestamp with time zone DEFAULT NULL
);
CREATE INDEX recovery_code_account_idx ON recovery_code (account_id);

-- ID token signing keys (plan C011/C018). Private keys are AES-GCM ciphertext under the keyring.
CREATE TABLE signing_key (
    kid                varchar(64)   NOT NULL PRIMARY KEY,
    algorithm          varchar(10)   NOT NULL,
    public_jwk         varchar(4000) NOT NULL,
    private_ciphertext varchar(8000) NOT NULL,
    status             varchar(16)   NOT NULL,
    created_at         timestamp with time zone NOT NULL,
    activated_at       timestamp with time zone DEFAULT NULL,
    retired_at         timestamp with time zone DEFAULT NULL,
    CONSTRAINT signing_key_status_ck CHECK (status IN ('NEXT', 'ACTIVE', 'RETIRED'))
);

-- AuthKit's own view of each OAuth client (plan C009), next to the framework's registered client row.
CREATE TABLE client_policy (
    client_id         varchar(100) NOT NULL PRIMARY KEY,
    kind              varchar(20)  NOT NULL,
    status            varchar(16)  NOT NULL,
    managed_by        varchar(16)  NOT NULL,
    requires_consent  boolean      NOT NULL,
    secret_version    integer      NOT NULL,
    created_by        varchar(64)  NOT NULL,
    created_at        timestamp with time zone NOT NULL,
    updated_at        timestamp with time zone NOT NULL,
    CONSTRAINT client_policy_status_ck CHECK (status IN ('ACTIVE', 'DISABLED')),
    CONSTRAINT client_policy_kind_ck CHECK (kind IN ('web', 'resource-server')),
    CONSTRAINT client_policy_managed_ck CHECK (managed_by IN ('config', 'console'))
);

-- Spring Authorization Server consent records (scopes a person approved for a client).
CREATE TABLE oauth2_authorization_consent (
    registered_client_id varchar(100)  NOT NULL,
    principal_name       varchar(200)  NOT NULL,
    authorities          varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);

-- Two-person approvals (plan C015): bound to one action, one target at one version, used once.
CREATE TABLE approval_request (
    id             varchar(36)  NOT NULL PRIMARY KEY,
    action         varchar(30)  NOT NULL,
    target_login   varchar(64)  NOT NULL,
    target_version integer      NOT NULL,
    requester      varchar(64)  NOT NULL,
    reason         varchar(300) NOT NULL,
    state          varchar(16)  NOT NULL,
    approver       varchar(64)  DEFAULT NULL,
    created_at     timestamp with time zone NOT NULL,
    decided_at     timestamp with time zone DEFAULT NULL,
    expires_at     timestamp with time zone NOT NULL,
    CONSTRAINT approval_state_ck CHECK (state IN ('PENDING', 'APPROVED', 'REJECTED', 'EXECUTED', 'EXPIRED')),
    CONSTRAINT approval_action_ck CHECK (action IN ('GRANT_ADMIN', 'RESET_FACTORS'))
);
CREATE INDEX approval_state_idx ON approval_request (state, created_at);

-- Fixed-window rate limit counters (plan C016). Keys are digests, never raw logins or addresses.
CREATE TABLE rate_bucket (
    bucket_key   varchar(120) NOT NULL PRIMARY KEY,
    window_start timestamp with time zone NOT NULL,
    hit_count    integer      NOT NULL
);

-- Audit events carry the request id they came from (plan C017 correlation).
ALTER TABLE audit_event ADD COLUMN request_id varchar(40) DEFAULT NULL;
CREATE INDEX audit_event_type_idx ON audit_event (event_type, id);
