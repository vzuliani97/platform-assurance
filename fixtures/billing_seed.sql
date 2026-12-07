-- Synthetic billing data modelled on the Yamesi invoice structure. No real customers.
DROP TABLE IF EXISTS invoice_lines, invoices, customers CASCADE;
CREATE TABLE customers (
  id          integer PRIMARY KEY,
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE invoices (
  id           integer PRIMARY KEY,
  customer_id  integer NOT NULL REFERENCES customers(id),
  number       text UNIQUE NOT NULL,
  currency     char(3) NOT NULL DEFAULT 'COP',
  total_minor  bigint NOT NULL CHECK (total_minor >= 0),
  created_at   timestamptz NOT NULL
);
CREATE TABLE invoice_lines (
  id               integer PRIMARY KEY,
  invoice_id       integer NOT NULL REFERENCES invoices(id),
  quantity         integer NOT NULL CHECK (quantity > 0),
  unit_price_minor bigint NOT NULL CHECK (unit_price_minor >= 0),
  line_total_minor bigint NOT NULL
);
INSERT INTO customers (id, name)
  SELECT g, 'Synthetic customer ' || g FROM generate_series(1, 50) g;
INSERT INTO invoices (id, customer_id, number, total_minor, created_at)
  SELECT i, (i % 50) + 1, 'SYN-' || lpad(i::text, 6, '0'),
         0,
         timestamptz '2026-12-01 00:00:00+00' + i * interval '10 minutes'
  FROM generate_series(1, 200) i;
INSERT INTO invoice_lines (id, invoice_id, quantity, unit_price_minor, line_total_minor)
  SELECT g, ((g - 1) / 3) + 1, (g % 4) + 1, ((g * 7919) % 900000 + 1000) * 100,
         ((g % 4) + 1) * (((g * 7919) % 900000 + 1000) * 100)
  FROM generate_series(1, 600) g;
UPDATE invoices i SET total_minor = l.total
  FROM (SELECT invoice_id, sum(line_total_minor) AS total FROM invoice_lines GROUP BY invoice_id) l
  WHERE l.invoice_id = i.id;
