-- VibeGuard waitlist in Supabase. Paste into Supabase → SQL Editor → Run. Safe to run again.
--
-- Anyone (the public landing page, with the anon key) may ADD a sign-up but not read, change or delete any.
-- Only the emails in waitlist_admins, signed in with Google, may read and delete sign-ups.
-- No service_role key is needed anywhere.

create table if not exists public.waitlist (
  id         uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  name       text not null check (char_length(btrim(name)) between 1 and 100),
  email      text not null check (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  package    text check (package is null or package in ('report', 'fix', 'improve')),
  link       text check (link is null or char_length(link) <= 300),
  source     text check (source is null or char_length(source) <= 40)
);
alter table public.waitlist enable row level security;

-- Who may read the list. No policies on this table, so it can't be read or changed through the API.
create table if not exists public.waitlist_admins (email text primary key);
alter table public.waitlist_admins enable row level security;

-- Runs with the owner's rights so it can look at waitlist_admins; only answers "is the signed-in user an admin?".
create or replace function public.is_waitlist_admin() returns boolean
  language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.waitlist_admins
                 where email = lower(coalesce(auth.jwt() ->> 'email', '')))
$$;
revoke all on function public.is_waitlist_admin() from public;
grant execute on function public.is_waitlist_admin() to authenticated;

drop policy if exists "anyone can join the waitlist" on public.waitlist;
create policy "anyone can join the waitlist" on public.waitlist
  for insert to anon, authenticated with check (true);

drop policy if exists "admins read the waitlist" on public.waitlist;
create policy "admins read the waitlist" on public.waitlist
  for select to authenticated using (public.is_waitlist_admin());

drop policy if exists "admins delete from the waitlist" on public.waitlist;
create policy "admins delete from the waitlist" on public.waitlist
  for delete to authenticated using (public.is_waitlist_admin());

-- The only admin. Running this script again removes anyone else who was added.
insert into public.waitlist_admins (email) values ('keyankarthik01@gmail.com') on conflict do nothing;
delete from public.waitlist_admins where email <> 'keyankarthik01@gmail.com';
