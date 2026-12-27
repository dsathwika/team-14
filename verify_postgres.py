
from sqlalchemy import create_engine, inspect, text
from config import Config

engine = create_engine(Config.SQLALCHEMY_DATABASE_URI)
inspector = inspect(engine)

def quote(identifier):
    return engine.dialect.identifier_preparer.quote(identifier)

total_violations = 0
checked_constraints = 0

print("\nPOSTGRESQL FOREIGN KEY INTEGRITY CHECK")
print("=" * 55)

with engine.connect() as conn:
    # Read-only transaction
    conn.execute(text("SET TRANSACTION READ ONLY"))

    tables = inspector.get_table_names(schema="public")

    for table in tables:
        foreign_keys = inspector.get_foreign_keys(
            table, schema="public"
        )

        for fk in foreign_keys:
            child_cols = fk.get("constrained_columns") or []
            parent_cols = fk.get("referred_columns") or []
            parent_table = fk.get("referred_table")
            parent_schema = fk.get("referred_schema") or "public"

            if not child_cols or not parent_cols or not parent_table:
                continue

            checked_constraints += 1

            child = f'{quote("public")}.{quote(table)}'
            parent = (
                f'{quote(parent_schema)}.{quote(parent_table)}'
            )

            conditions = " AND ".join(
                f'c.{quote(cc)} = p.{quote(pc)}'
                for cc, pc in zip(child_cols, parent_cols)
            )

            non_null = " AND ".join(
                f'c.{quote(col)} IS NOT NULL'
                for col in child_cols
            )

            query = text(f"""
                SELECT COUNT(*)
                FROM {child} c
                WHERE {non_null}
                  AND NOT EXISTS (
                      SELECT 1
                      FROM {parent} p
                      WHERE {conditions}
                  )
            """)

            count = conn.execute(query).scalar_one()

            if count:
                total_violations += count
                print(
                    f"FAIL: {table} -> {parent_table}: "
                    f"{count} orphan row(s)"
                )
            else:
                print(f"OK: {table} -> {parent_table}")

    constraints = conn.execute(text("""
        SELECT conrelid::regclass AS table_name,
               conname,
               convalidated
        FROM pg_constraint
        WHERE contype = 'f'
          AND connamespace = 'public'::regnamespace
        ORDER BY conrelid::regclass::text, conname
    """)).fetchall()

    not_validated = [row for row in constraints if not row[2]]

    print("\n" + "=" * 55)
    print(f"Foreign-key relationships checked: {checked_constraints}")
    print(f"Orphan rows found: {total_violations}")
    print(f"Unvalidated FK constraints: {len(not_validated)}")

    for row in not_validated:
        print(f"NOT VALIDATED: {row[0]} - {row[1]}")

    if total_violations == 0 and not not_validated:
        print("\nRESULT: All checked foreign keys passed.")
    else:
        print("\nRESULT: Further investigation required.")

engine.dispose()
