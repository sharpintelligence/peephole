CREATE TABLE tag_listings (
    package text NOT NULL,
    version text NOT NULL,
    listed_at timestamptz NOT NULL,
    PRIMARY KEY (package, version)
);

CREATE TABLE newer_tags (
    package text NOT NULL,
    version text NOT NULL,
    tag text NOT NULL,
    absent_at timestamptz,
    PRIMARY KEY (package, version, tag)
);
