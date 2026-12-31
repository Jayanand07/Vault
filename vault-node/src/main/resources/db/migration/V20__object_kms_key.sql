-- V20: Record the KEK/KMS key ID used to envelope-encrypt each object version (mirrors VLTENC01 header).

ALTER TABLE objects
    ADD COLUMN IF NOT EXISTS kms_key_id VARCHAR(255);
