ALTER TABLE system_settings
    ADD COLUMN IF NOT EXISTS system_mail_relay_profile_id UUID REFERENCES relay_profiles(id) ON DELETE SET NULL;
