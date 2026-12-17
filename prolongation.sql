CREATE TABLE IF NOT EXISTS prolongation (
    id SERIAL PRIMARY KEY,
    reservation_id INTEGER NOT NULL REFERENCES reservations(id) ON DELETE CASCADE,
    user_client_id INTEGER NOT NULL REFERENCES users(id),
    user_owner_id INTEGER NOT NULL REFERENCES users(id),
    house_id INTEGER NOT NULL REFERENCES houses(id),
    last_night DATE NOT NULL,
    new_date_out DATE NOT NULL,
    number_of_days INTEGER NOT NULL CHECK (number_of_days > 0),
    price NUMERIC(12, 2) NOT NULL CHECK (price >= 0),
    type BOOLEAN NOT NULL DEFAULT FALSE,
    payer BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (new_date_out > last_night)
);

ALTER TABLE prolongation ADD COLUMN IF NOT EXISTS type BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE prolongation ADD COLUMN IF NOT EXISTS payer BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_prolongation_reservation_id ON prolongation(reservation_id);
CREATE INDEX IF NOT EXISTS idx_prolongation_client_id ON prolongation(user_client_id);
CREATE INDEX IF NOT EXISTS idx_prolongation_owner_id ON prolongation(user_owner_id);
CREATE INDEX IF NOT EXISTS idx_prolongation_house_id ON prolongation(house_id);
