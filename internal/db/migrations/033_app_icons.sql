ALTER TABLE forward_apps ADD COLUMN icon_url TEXT NOT NULL DEFAULT '';
ALTER TABLE forward_apps ADD COLUMN icon_data BLOB;
ALTER TABLE forward_apps ADD COLUMN icon_mime TEXT NOT NULL DEFAULT '';
