create table users (
  id uuid primary key default gen_random_uuid(),
  phone text unique not null,
  pass_hash text not null,
  last_inbound timestamptz
);
create table tasks (
  id bigint generated always as identity primary key,
  user_id uuid not null references users(id) on delete cascade,
  title text not null,
  done boolean not null default false,
  created_at timestamptz not null default now()
);
alter table users enable row level security;
alter table tasks enable row level security;