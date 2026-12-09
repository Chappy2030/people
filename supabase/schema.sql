-- Contacts for people.chappy.fish. One row per contact, private to its owner.
-- Uses private.required_aal() from Money Thing's schema (same project).
create table if not exists public.contacts (
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  id text not null check (id ~ '^c[a-z0-9]{4,30}$'),
  data jsonb not null check (pg_column_size(data) < 20000),
  updated_at timestamptz not null default now(),
  primary key (user_id, id)
);
alter table public.contacts enable row level security;
alter table public.contacts force row level security;
revoke all on public.contacts from anon, public;
grant select, insert, update, delete on public.contacts to authenticated;

drop policy if exists "own contacts" on public.contacts;
drop policy if exists "require 2-step when enrolled" on public.contacts;
create policy "own contacts" on public.contacts for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "require 2-step when enrolled" on public.contacts
  as restrictive for all to authenticated
  using (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()))
  with check (array[(select auth.jwt() ->> 'aal')] <@ (select private.required_aal()));
