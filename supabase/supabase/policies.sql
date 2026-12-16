-- =============================================================================
-- FindIt  |  supabase/policies.sql
-- Run this file SECOND (after schema.sql).   Safe to run more than once.
--
-- What this file does
--   1. Turns on Row Level Security (RLS) for every table
--   2. Sets table and column privileges (the app can only touch what it needs)
--   3. Locks down who may execute which function
--   4. Creates the RLS policies (school-level isolation + admin rights)
--   5. Creates the private 'item-photos' storage bucket and its policies
--   6. Enables realtime updates for items, claims and profiles
--
-- Design rule: the desktop app only ever uses the public ("anon"/publishable)
-- key plus the signed-in user's token. Everything below is enforced by the
-- database, so a modified client cannot bypass it.
-- =============================================================================


-- -----------------------------------------------------------------------------
-- 1. ROW LEVEL SECURITY
-- -----------------------------------------------------------------------------
alter table public.schools    enable row level security;
alter table public.profiles   enable row level security;
alter table public.categories enable row level security;
alter table public.items      enable row level security;
alter table public.claims     enable row level security;


-- -----------------------------------------------------------------------------
-- 2. TABLE AND COLUMN PRIVILEGES
--    Start from zero, then grant only what is needed.
--    Anything not granted here can only happen through the RPC functions.
-- -----------------------------------------------------------------------------
-- Newer Supabase projects no longer grant access automatically, so be explicit.
grant usage on schema public to anon, authenticated;

revoke all on public.schools, public.profiles, public.categories, public.items, public.claims
  from anon, authenticated;

-- Categories: read only
grant select on public.categories to authenticated;

-- Schools: read; admins may rename (policy limits this to their own school)
grant select on public.schools to authenticated;
grant update (name) on public.schools to authenticated;

-- Profiles: read; members may edit only their own name / class / section.
-- role, status, school_id and email are NOT updatable from the app.
grant select on public.profiles to authenticated;
grant update (full_name, class_name, section) on public.profiles to authenticated;

-- Items: school_id, reporter_id, reporter_name and status are set by a trigger
-- on insert, so they are deliberately missing from the INSERT grant.
grant select, delete on public.items to authenticated;
grant insert (report_type, item_name, category, description, event_date, location, photo_path, contact_details)
  on public.items to authenticated;
grant update (item_name, category, description, event_date, location, photo_path, contact_details, status)
  on public.items to authenticated;

-- Claims: read only. Create / cancel / review go through submit_claim,
-- cancel_claim and review_claim.
grant select on public.claims to authenticated;


-- -----------------------------------------------------------------------------
-- 3. FUNCTION EXECUTE PRIVILEGES
--    Postgres lets everyone execute new functions by default; remove that.
-- -----------------------------------------------------------------------------

-- Trigger functions and internals: nobody calls these directly.
revoke execute on function public.handle_new_user()            from public, anon, authenticated;
revoke execute on function public.set_updated_at()             from public, anon, authenticated;
revoke execute on function public.profiles_after_name_change() from public, anon, authenticated;
revoke execute on function public.items_before_insert()        from public, anon, authenticated;
revoke execute on function public.items_before_update()        from public, anon, authenticated;
revoke execute on function public.items_after_status_change()  from public, anon, authenticated;
revoke execute on function public.generate_school_code()       from public, anon, authenticated;

-- Helpers used inside policies (evaluated as the signed-in user)
revoke execute on function public.my_school_id()      from public, anon, authenticated;
revoke execute on function public.current_school_id() from public, anon, authenticated;
revoke execute on function public.is_school_admin()   from public, anon, authenticated;
grant  execute on function public.my_school_id()      to authenticated;
grant  execute on function public.current_school_id() to authenticated;
grant  execute on function public.is_school_admin()   to authenticated;

-- RPCs for signed-in members
revoke execute on function public.submit_claim(uuid, text)          from public, anon, authenticated;
revoke execute on function public.cancel_claim(uuid)                from public, anon, authenticated;
revoke execute on function public.school_stats()                    from public, anon, authenticated;
grant  execute on function public.submit_claim(uuid, text)          to authenticated;
grant  execute on function public.cancel_claim(uuid)                to authenticated;
grant  execute on function public.school_stats()                    to authenticated;

-- RPCs for school administrators (each one re-checks the admin role itself)
revoke execute on function public.regenerate_school_code()          from public, anon, authenticated;
revoke execute on function public.approve_member(uuid)              from public, anon, authenticated;
revoke execute on function public.remove_member(uuid)               from public, anon, authenticated;
revoke execute on function public.review_claim(uuid, text, text)    from public, anon, authenticated;
grant  execute on function public.regenerate_school_code()          to authenticated;
grant  execute on function public.approve_member(uuid)              to authenticated;
grant  execute on function public.remove_member(uuid)               to authenticated;
grant  execute on function public.review_claim(uuid, text, text)    to authenticated;

-- Needed before sign-up, so callable without a session
revoke execute on function public.check_school_code(text) from public, anon, authenticated;
grant  execute on function public.check_school_code(text) to anon, authenticated;


-- -----------------------------------------------------------------------------
-- 4. ROW LEVEL SECURITY POLICIES
--    (select public.fn()) wrappers let Postgres evaluate the helper once per
--    query instead of once per row.
-- -----------------------------------------------------------------------------

-- 4.1 schools -----------------------------------------------------------------
drop policy if exists schools_select_own   on public.schools;
drop policy if exists schools_update_admin on public.schools;

create policy schools_select_own on public.schools
  for select to authenticated
  using (id = (select public.my_school_id()));

create policy schools_update_admin on public.schools
  for update to authenticated
  using      (id = (select public.current_school_id()) and (select public.is_school_admin()))
  with check (id = (select public.current_school_id()) and (select public.is_school_admin()));
-- No INSERT / DELETE policy: schools are created only by the sign-up trigger.


-- 4.2 profiles ----------------------------------------------------------------
drop policy if exists profiles_select_self  on public.profiles;
drop policy if exists profiles_select_admin on public.profiles;
drop policy if exists profiles_update_self  on public.profiles;

-- Students do not see each other's e-mail / class. Reports carry reporter_name.
create policy profiles_select_self on public.profiles
  for select to authenticated
  using (id = (select auth.uid()));

create policy profiles_select_admin on public.profiles
  for select to authenticated
  using (school_id = (select public.current_school_id()) and (select public.is_school_admin()));

create policy profiles_update_self on public.profiles
  for update to authenticated
  using      (id = (select auth.uid()))
  with check (id = (select auth.uid()));
-- No INSERT / DELETE policy: profiles are created by the sign-up trigger.


-- 4.3 categories --------------------------------------------------------------
drop policy if exists categories_select_all on public.categories;

create policy categories_select_all on public.categories
  for select to authenticated
  using (true);


-- 4.4 items -------------------------------------------------------------------
drop policy if exists items_select_school  on public.items;
drop policy if exists items_insert_member  on public.items;
drop policy if exists items_update_owner   on public.items;
drop policy if exists items_update_admin   on public.items;
drop policy if exists items_delete_owner   on public.items;
drop policy if exists items_delete_admin   on public.items;

-- Only approved members of the SAME school; removed reports stay visible to
-- their author and to admins only.
create policy items_select_school on public.items
  for select to authenticated
  using (
    school_id = (select public.current_school_id())
    and (
      status <> 'removed'
      or reporter_id = (select auth.uid())
      or (select public.is_school_admin())
    )
  );

create policy items_insert_member on public.items
  for insert to authenticated
  with check (
    school_id   = (select public.current_school_id())
    and reporter_id = (select auth.uid())
  );

create policy items_update_owner on public.items
  for update to authenticated
  using (
    reporter_id = (select auth.uid())
    and school_id = (select public.current_school_id())
    and status <> 'removed'
  )
  with check (
    reporter_id = (select auth.uid())
    and school_id = (select public.current_school_id())
    and status <> 'removed'
  );

create policy items_update_admin on public.items
  for update to authenticated
  using      (school_id = (select public.current_school_id()) and (select public.is_school_admin()))
  with check (school_id = (select public.current_school_id()) and (select public.is_school_admin()));

create policy items_delete_owner on public.items
  for delete to authenticated
  using (
    reporter_id = (select auth.uid())
    and school_id = (select public.current_school_id())
    and status <> 'removed'
  );

create policy items_delete_admin on public.items
  for delete to authenticated
  using (school_id = (select public.current_school_id()) and (select public.is_school_admin()));


-- 4.5 claims ------------------------------------------------------------------
drop policy if exists claims_select_own   on public.claims;
drop policy if exists claims_select_admin on public.claims;

create policy claims_select_own on public.claims
  for select to authenticated
  using (claimant_id = (select auth.uid()));

create policy claims_select_admin on public.claims
  for select to authenticated
  using (school_id = (select public.current_school_id()) and (select public.is_school_admin()));
-- No INSERT / UPDATE / DELETE policy: only the claim RPC functions change claims.


-- -----------------------------------------------------------------------------
-- 5. STORAGE: private bucket for item photographs
--    Object path:  <school_id>/<user_id>/<random-name>.<jpg|png|webp>
--    The app shows photos through short-lived signed URLs.
-- -----------------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('item-photos', 'item-photos', false, 5242880,
        array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update
  set public             = false,
      file_size_limit    = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists item_photos_select on storage.objects;
drop policy if exists item_photos_insert on storage.objects;
drop policy if exists item_photos_delete on storage.objects;

-- Read: any approved member of the school whose id is the first folder
create policy item_photos_select on storage.objects
  for select to authenticated
  using (
    bucket_id = 'item-photos'
    and (storage.foldername(name))[1] = (select public.current_school_id())::text
  );

-- Upload: only into  <my school>/<my user id>/...
create policy item_photos_insert on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'item-photos'
    and (storage.foldername(name))[1] = (select public.current_school_id())::text
    and (storage.foldername(name))[2] = (select auth.uid())::text
  );

-- Delete: the uploader, or an admin of that school
create policy item_photos_delete on storage.objects
  for delete to authenticated
  using (
    bucket_id = 'item-photos'
    and (storage.foldername(name))[1] = (select public.current_school_id())::text
    and (
      (storage.foldername(name))[2] = (select auth.uid())::text
      or (select public.is_school_admin())
    )
  );


-- -----------------------------------------------------------------------------
-- 6. REALTIME (live dashboard refresh). RLS still applies to realtime events.
-- -----------------------------------------------------------------------------
do $$
declare
  t text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach t in array array['items', 'claims', 'profiles'] loop
      if not exists (
        select 1 from pg_publication_tables
        where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t
      ) then
        execute format('alter publication supabase_realtime add table public.%I', t);
      end if;
    end loop;
  end if;
end $$;
