-- CAR EMPIRE: accounts, cloud saves, friendships and global money leaderboard
-- Run this file in Supabase Dashboard > SQL Editor.

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  display_name text not null default 'Spieler',
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_username_lower_unique
  on public.profiles (lower(username));

create table if not exists public.game_saves (
  user_id uuid primary key references auth.users(id) on delete cascade,
  save_data jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.friendships (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete cascade,
  addressee_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending', 'accepted', 'declined')),
  created_at timestamptz not null default now(),
  constraint friendships_no_self check (requester_id <> addressee_id),
  constraint friendships_unique_pair unique (requester_id, addressee_id)
);
create index if not exists friendships_addressee_status_idx on public.friendships (addressee_id, status);
create index if not exists friendships_requester_status_idx on public.friendships (requester_id, status);

-- Trusted balance used by the global ranking. Only server-side code using the
-- service-role key may change this table; never expose that key in the browser.
create table if not exists public.leaderboard_money (
  user_id uuid primary key references auth.users(id) on delete cascade,
  money bigint not null default 0 check (money >= 0),
  updated_at timestamptz not null default now()
);

create or replace view public.global_money_leaderboard
with (security_invoker = true)
as
  select
    row_number() over (order by lm.money desc, lm.updated_at asc) as rank,
    p.username,
    p.display_name,
    lm.money,
    lm.updated_at
  from public.leaderboard_money lm
  join public.profiles p on p.id = lm.user_id;

create or replace function public.handle_new_car_empire_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, username, display_name)
  values (
    new.id,
    'spieler_' || replace(left(new.id::text, 8), '-', ''),
    coalesce(nullif(new.raw_user_meta_data ->> 'display_name', ''), 'Spieler')
  );
  insert into public.leaderboard_money (user_id, money) values (new.id, 0);
  return new;
end;
$$;

drop trigger if exists on_car_empire_user_created on auth.users;
create trigger on_car_empire_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_car_empire_user();

alter table public.profiles enable row level security;
alter table public.game_saves enable row level security;
alter table public.friendships enable row level security;
alter table public.leaderboard_money enable row level security;

-- Signed-in users can discover profiles, but only edit their own display name.
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;
drop policy if exists "Signed-in players can view profiles" on public.profiles;
create policy "Signed-in players can view profiles" on public.profiles
  for select to authenticated using (true);
drop policy if exists "Players can update own profile" on public.profiles;
create policy "Players can update own profile" on public.profiles
  for update to authenticated using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- Each account can access only its own cloud save.
revoke all on public.game_saves from anon, authenticated;
grant select, insert, update on public.game_saves to authenticated;
drop policy if exists "Players can read own save" on public.game_saves;
create policy "Players can read own save" on public.game_saves
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "Players can create own save" on public.game_saves;
create policy "Players can create own save" on public.game_saves
  for insert to authenticated with check (user_id = (select auth.uid()));
drop policy if exists "Players can update own save" on public.game_saves;
create policy "Players can update own save" on public.game_saves
  for update to authenticated using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));

-- Friendship requests: sender creates; recipient responds.
revoke all on public.friendships from anon, authenticated;
grant select, insert on public.friendships to authenticated;
grant update (status) on public.friendships to authenticated;
drop policy if exists "Players can view their friendships" on public.friendships;
create policy "Players can view their friendships" on public.friendships
  for select to authenticated using (
    requester_id = (select auth.uid()) or addressee_id = (select auth.uid())
  );
drop policy if exists "Players can send friend requests" on public.friendships;
create policy "Players can send friend requests" on public.friendships
  for insert to authenticated with check (
    requester_id = (select auth.uid()) and status = 'pending'
    and requester_id <> addressee_id
  );
drop policy if exists "Recipients can respond to friend requests" on public.friendships;
create policy "Recipients can respond to friend requests" on public.friendships
  for update to authenticated
  using (addressee_id = (select auth.uid()) and status = 'pending')
  with check (addressee_id = (select auth.uid()) and status in ('accepted', 'declined'));

-- Everyone signed in can read the global ranking; browser clients cannot write scores.
revoke all on public.leaderboard_money from anon, authenticated;
grant select on public.global_money_leaderboard to authenticated;
revoke all on public.global_money_leaderboard from anon;
drop policy if exists "Signed-in users can read money leaderboard" on public.leaderboard_money;
create policy "Signed-in users can read money leaderboard" on public.leaderboard_money
  for select to authenticated using (true);

-- Required because the leaderboard view uses security_invoker.
-- RLS limits this SELECT to signed-in users; no client write access is granted.
grant select on public.leaderboard_money to authenticated;
