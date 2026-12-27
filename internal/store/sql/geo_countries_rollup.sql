SELECT country, SUM(packets), SUM(octets), SUM(flows)
FROM geo_country_5m
WHERE bucket_ms >= ? AND bucket_ms < ? AND (? = '' OR country = ?)
GROUP BY country
ORDER BY SUM(octets) DESC, country
