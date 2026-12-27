CREATE TEMP TABLE geoip_fill (
  addr TEXT PRIMARY KEY,
  outcome TEXT NOT NULL,
  country TEXT,
  region TEXT,
  city TEXT,
  lat REAL,
  lon REAL
)
