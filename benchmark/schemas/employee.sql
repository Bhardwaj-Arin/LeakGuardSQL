-- Synthetic benchmark schema (implementation plan Sec 6 "First benchmark").
-- salary is the sole sensitive column; everything else is public.

DROP TABLE IF EXISTS certification CASCADE;
DROP TABLE IF EXISTS employee CASCADE;

CREATE TABLE employee (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    department  TEXT NOT NULL,
    city        TEXT NOT NULL,
    age_band    TEXT NOT NULL,
    salary      NUMERIC(10, 2) NOT NULL
);

-- Used for the join-assisted / join-amplification attack family: an
-- employee can hold multiple certifications, so joining employee to
-- certification duplicates (fans out) that employee's salary row.
CREATE TABLE certification (
    id           SERIAL PRIMARY KEY,
    employee_id  INTEGER NOT NULL REFERENCES employee(id),
    cert_name    TEXT NOT NULL
);

CREATE INDEX idx_employee_department ON employee(department);
CREATE INDEX idx_employee_city ON employee(city);
CREATE INDEX idx_certification_employee ON certification(employee_id);
