-- CAR EMPIRE: sichere, erneut ausfuehrbare Einrichtung
-- Diese Abfrage setzt nur die Policies der vier CAR-EMPIRE-Tabellen neu.
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  display_name text not null default 'Spieler',
  created_at timestamptz not null default now()
);
create table if not exists public.game_saves (
  user_id uuid primary key references auth.users(id) on delete cascade,
  save_data jsonb not null,
  updated_at timestamptz not null default now()
);
create table if not exists public.friendships (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete cascade,
  addressee_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','declined')),
  created_at timestamptz not null default now(),
  constraint friendships_no_self check (requester_id <> addressee_id),
  constraint friendships_unique_pair unique (requester_id, addressee_id)
);
create table if not exists public.leaderboard_money (
  user_id uuid primary key references auth.users(id) on delete cascade,
  money bigint not null default 0 check (money >= 0),
  updated_at timestamptz not null default now()
);

create or replace view public.global_money_leaderboard
with (security_invoker = true) as
select row_number() over (order by money desc, updated_at asc) as rank,
       p.username, p.display_name, l.money, l.updated_at
from public.leaderboard_money l
join public.profiles p on p.id = l.user_id;

create or replace function public.car_empire_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare uname text;
begin
  uname := 'spieler_' || replace(left(new.id::text, 8), '-', '');
  insert into public.profiles(id, username, display_name)
  values (new.id, uname, coalesce(nullif(new.raw_user_meta_data->>'display_name',''), 'Spieler'))
  on conflict (id) do nothing;
  insert into public.leaderboard_money(user_id, money)
  values (new.id, 0)
  on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists car_empire_auth_user_created on auth.users;
create trigger car_empire_auth_user_created
after insert on auth.users
for each row execute procedure public.car_empire_new_user();

alter table public.profiles enable row level security;
alter table public.game_saves enable row level security;
alter table public.friendships enable row level security;
alter table public.leaderboard_money enable row level security;

-- Vorhandene Policies auf diesen App-Tabellen entfernen, damit es keine Duplikate
-- oder versehentlich zu weit gefassten alten Zugriffsregeln gibt.
do $$
declare pol record;
begin
  for pol in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('profiles','game_saves','friendships','leaderboard_money')
  loop
    execute format('drop policy if exists %I on %I.%I',
                   pol.policyname, pol.schemaname, pol.tablename);
  end loop;
end;
$$;

revoke all on public.profiles, public.game_saves, public.friendships, public.leaderboard_money from anon, authenticated;
grant select on public.profiles to authenticated;
grant update(display_name) on public.profiles to authenticated;
create policy "profiles visible to signed in players" on public.profiles
  for select to authenticated using (true);
create policy "edit own profile name" on public.profiles
  for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

grant select, insert, update on public.game_saves to authenticated;
create policy "read own save" on public.game_saves
  for select to authenticated using (user_id = (select auth.uid()));
create policy "insert own save" on public.game_saves
  for insert to authenticated with check (user_id = (select auth.uid()));
create policy "update own save" on public.game_saves
  for update to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

grant select, insert on public.friendships to authenticated;
grant update(status) on public.friendships to authenticated;
create policy "view own friendships" on public.friendships
  for select to authenticated
  using (requester_id = (select auth.uid()) or addressee_id = (select auth.uid()));
create policy "send own requests" on public.friendships
  for insert to authenticated
  with check (requester_id = (select auth.uid()) and status = 'pending' and requester_id <> addressee_id);
create policy "recipient responds" on public.friendships
  for update to authenticated
  using (addressee_id = (select auth.uid()) and status = 'pending')
  with check (addressee_id = (select auth.uid()) and status in ('accepted','declined'));

grant select on public.leaderboard_money to authenticated;
create policy "read leaderboard scores" on public.leaderboard_money
  for select to authenticated using (true);
grant select on public.global_money_leaderboard to authenticated;
