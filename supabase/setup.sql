-- CAR EMPIRE online backend: accounts, private cloud saves, friends, global money ranking
-- Run in Supabase Dashboard > SQL Editor > New query.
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
  check (requester_id <> addressee_id),
  unique (requester_id, addressee_id)
);
create table if not exists public.leaderboard_money (
  user_id uuid primary key references auth.users(id) on delete cascade,
  money bigint not null default 0 check (money >= 0),
  updated_at timestamptz not null default now()
);
create or replace function public.car_empire_new_user()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles(id, username, display_name)
  values(new.id, 'spieler_' || replace(left(new.id::text,8),'-',''),
    coalesce(nullif(new.raw_user_meta_data->>'display_name',''),'Spieler'));
  insert into public.leaderboard_money(user_id,money) values(new.id,0);
  return new;
end;
$$;
drop trigger if exists car_empire_auth_user_created on auth.users;
create trigger car_empire_auth_user_created after insert on auth.users
for each row execute procedure public.car_empire_new_user();

alter table public.profiles enable row level security;
alter table public.game_saves enable row level security;
alter table public.friendships enable row level security;
alter table public.leaderboard_money enable row level security;

revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update(display_name) on public.profiles to authenticated;
create policy "profiles visible to signed in players" on public.profiles
for select to authenticated using (true);
create policy "players update own display name" on public.profiles
for update to authenticated using (id = (select auth.uid()))
with check (id = (select auth.uid()));

revoke all on public.game_saves from anon, authenticated;
grant select, insert, update on public.game_saves to authenticated;
create policy "read own cloud save" on public.game_saves
for select to authenticated using (user_id = (select auth.uid()));
create policy "create own cloud save" on public.game_saves
for insert to authenticated with check (user_id = (select auth.uid()));
create policy "update own cloud save" on public.game_saves
for update to authenticated using (user_id = (select auth.uid()))
with check (user_id = (select auth.uid()));

revoke all on public.friendships from anon, authenticated;
grant select, insert on public.friendships to authenticated;
grant update(status) on public.friendships to authenticated;
create policy "view own friendships" on public.friendships
for select to authenticated using (
 requester_id = (select auth.uid()) or addressee_id = (select auth.uid()));
create policy "send own friend requests" on public.friendships
for insert to authenticated with check (
 requester_id = (select auth.uid()) and status = 'pending' and requester_id <> addressee_id);
create policy "recipient responds to request" on public.friendships
for update to authenticated using (
 addressee_id = (select auth.uid()) and status = 'pending')
with check (addressee_id = (select auth.uid()) and status in ('accepted','declined'));

-- Read-only ranking. Do not grant browser clients permission to change balances.
revoke all on public.leaderboard_money from anon, authenticated;
grant select on public.leaderboard_money to authenticated;
create policy "signed-in users read ranking balances" on public.leaderboard_money
for select to authenticated using (true);
create or replace view public.global_money_leaderboard
with (security_invoker = true) as
select row_number() over(order by lm.money desc, lm.updated_at asc) as rank,
       p.username, p.display_name, lm.money, lm.updated_at
from public.leaderboard_money lm join public.profiles p on p.id = lm.user_id;
grant select on public.global_money_leaderboard to authenticated;
