CREATE TABLE listed_lines (
    package text NOT NULL,
    line text NOT NULL,
    listed_at timestamptz NOT NULL,
    PRIMARY KEY (package, line)
);

CREATE TABLE listed_tags (
    package text NOT NULL,
    tag text NOT NULL,
    line text NOT NULL,
    absent_at timestamptz,
    first_seen_at timestamptz NOT NULL,
    PRIMARY KEY (package, tag)
);

INSERT INTO listed_lines (package, line, listed_at) SELECT DISTINCT package, '', now() FROM newer_tags;

INSERT INTO listed_tags (package, tag, line, absent_at, first_seen_at)
SELECT package, tag, '', max(absent_at), coalesce(max(absent_at), now()) FROM newer_tags GROUP BY package, tag;

DROP TABLE newer_tags, tag_listings;
