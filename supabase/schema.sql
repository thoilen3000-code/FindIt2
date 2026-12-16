-- =============================================================================
-- FindIt  |  supabase/schema.sql
-- Run this file FIRST:  Supabase Dashboard -> SQL Editor -> New query -> Run.
-- Then run supabase/policies.sql.   Safe to run more than once.
--
-- What this file creates
--   1. Enumerated types
--   2. Tables: schools, profiles, categories, items, claims
--   3. Indexes
--   4. Helper functions used by Row Level Security
--   5. Triggers (timestamps, sign-up handling, report guards)
--   6. RPC functions the desktop app calls for privileged actions
--   7. Seed data (categories)
-- =============================================================================


-- -----------------------------------------------------------------------------
-- 1. ENUMERATED TYPES
-- -----------------------------------------------------------------------------
do $$ begin
  create type public.user_role as enum ('student', 'teacher', 'admin');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.member_status as enum ('pending', 'approved', 'removed');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.report_type as enum ('lost', 'found');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.item_status as enum ('open', 'claimed', 'resolved', 'removed');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.claim_status as enum ('pending', 'approved', 'rejected', 'cancelled');
exception when duplicate_object then null; end $$;


-- -----------------------------------------------------------------------------
-- 2. TABLES
-- -----------------------------------------------------------------------------

-- 2.1 Schools -----------------------------------------------------------------
create table if not exists public.schools (
  id           uuid primary key default gen_random_uuid(),
  name         text not null check (char_length(btrim(name)) between 2 and 120),
  school_code  text not null unique check (school_code ~ '^[A-Z0-9]{8}$'),
  created_by   uuid references auth.users (id) on delete set null,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

-- 2.2 Profiles (one row per Supabase Auth user) -------------------------------
create table if not exists public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  school_id    uuid not null references public.schools (id) on delete cascade,
  full_name    text not null check (char_length(btrim(full_name)) between 2 and 100),
  email        text not null,
  class_name   text check (class_name is null or char_length(class_name) <= 30),
  section      text check (section is null or char_length(section) <= 30),
  role         public.user_role not null default 'student',
  status       public.member_status not null default 'pending',
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

-- 2.3 Categories (global list shown in the report forms) ----------------------
create table if not exists public.categories (
  name        text primary key,
  sort_order  integer not null default 100
);

-- 2.4 Items = lost and found reports ------------------------------------------
create table if not exists public.items (
  id               uuid primary key default gen_random_uuid(),
  school_id        uuid not null references public.schools (id) on delete cascade,
  reporter_id      uuid not null references public.profiles (id) on delete cascade,
  reporter_name    text not null,
  report_type      public.report_type not null,
  item_name        text not null check (char_length(btrim(item_name)) between 2 and 100),
  category         text not null references public.categories (name) on update cascade,
  description      text not null default '' check (char_length(description) <= 1000),
  event_date       date not null,                    -- date lost / date found
  location         text not null check (char_length(btrim(location)) between 2 and 150),
  photo_path       text,                             -- path inside the private 'item-photos' bucket
  contact_details  text not null check (char_length(btrim(contact_details)) between 3 and 200),
  status           public.item_status not null default 'open',
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  -- photo must live in  <school_id>/<reporter_id>/<file>.(jpg|png|webp)
  constraint items_photo_path_valid check (
    photo_path is null or (
      split_part(photo_path, '/', 1) = school_id::text
      and split_part(photo_path, '/', 2) = reporter_id::text
      and photo_path ~ '^[0-9a-f-]{36}/[0-9a-f-]{36}/[A-Za-z0-9_-]{1,64}\.(jpg|png|webp)$'
    )
  )
);

-- 2.5 Claims -------------------------------------------------------------------
create table if not exists public.claims (
  id                 uuid primary key default gen_random_uuid(),
  school_id          uuid not null references public.schools (id) on delete cascade,
  item_id            uuid not null,
  claimant_id        uuid not null,
  ownership_details  text not null check (char_length(btrim(ownership_details)) between 10 and 1000),
  status             public.claim_status not null default 'pending',
  admin_note         text check (admin_note is null or char_length(admin_note) <= 500),
  reviewed_by        uuid,
  reviewed_at        timestamptz,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now(),
  constraint claims_item_fkey     foreign key (item_id)     references public.items (id)    on delete cascade,
  constraint claims_claimant_fkey foreign key (claimant_id) references public.profiles (id) on delete cascade,
  constraint claims_reviewer_fkey foreign key (reviewed_by) references public.profiles (id) on delete set null
);


-- -----------------------------------------------------------------------------
-- 3. INDEXES
-- -----------------------------------------------------------------------------
create index if not exists profiles_school_status_idx on public.profiles (school_id, status);
create index if not exists items_school_feed_idx      on public.items (school_id, report_type, status, created_at desc);
create index if not exists items_reporter_idx         on public.items (reporter_id, created_at desc);
create index if not exists claims_school_status_idx   on public.claims (school_id, status, created_at desc);
create index if not exists claims_claimant_idx        on public.claims (claimant_id, created_at desc);
create index if not exists claims_item_idx            on public.claims (item_id);

-- One active (pending/approved) claim per person per item.
create unique index if not exists claims_one_active_per_user_item
  on public.claims (item_id, claimant_id)
  where status in ('pending', 'approved');


-- -----------------------------------------------------------------------------
-- 4. HELPER FUNCTIONS (used by Row Level Security and by the RPCs below)
--    SECURITY DEFINER so they can read profiles without triggering RLS recursion.
-- -----------------------------------------------------------------------------

-- School of the caller, for any non-removed membership (pending users included).
create or replace function public.my_school_id()
returns uuid
language sql stable security definer
set search_path = public
as $$
  select school_id
  from public.profiles
  where id = (select auth.uid()) and status <> 'removed'
$$;

-- School of the caller, ONLY when the membership is approved.
-- Every "same school" rule in the policies uses this one, so pending and
-- removed members automatically lose access to all school data.
create or replace function public.current_school_id()
returns uuid
language sql stable security definer
set search_path = public
as $$
  select school_id
  from public.profiles
  where id = (select auth.uid()) and status = 'approved'
$$;

create or replace function public.is_school_admin()
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.profiles
    where id = (select auth.uid()) and role = 'admin' and status = 'approved'
  )
$$;

-- Random 8-character school code (no I, O, 0, 1 to avoid confusion).
create or replace function public.generate_school_code()
returns text
language plpgsql volatile
set search_path = public
as $$
declare
  alphabet constant text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';  -- 32 characters
  bytes    bytea;
  code     text;
  attempts integer := 0;
begin
  loop
    bytes := decode(replace(gen_random_uuid()::text, '-', ''), 'hex');
    code := '';
    for i in 0..7 loop
      code := code || substr(alphabet, (get_byte(bytes, i) % 32) + 1, 1);
    end loop;
    exit when not exists (select 1 from public.schools where school_code = code);
    attempts := attempts + 1;
    if attempts > 20 then
      raise exception 'Could not generate a unique school code';
    end if;
  end loop;
  return code;
end;
$$;


-- -----------------------------------------------------------------------------
-- 5. TRIGGERS
-- -----------------------------------------------------------------------------

-- 5.1 updated_at -------------------------------------------------------------
create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

drop trigger if exists schools_set_updated_at  on public.schools;
drop trigger if exists profiles_set_updated_at on public.profiles;
drop trigger if exists items_set_updated_at    on public.items;
drop trigger if exists claims_set_updated_at   on public.claims;
create trigger schools_set_updated_at  before update on public.schools  for each row execute function public.set_updated_at();
create trigger profiles_set_updated_at before update on public.profiles for each row execute function public.set_updated_at();
create trigger items_set_updated_at    before update on public.items    for each row execute function public.set_updated_at();
create trigger claims_set_updated_at   before update on public.claims   for each row execute function public.set_updated_at();

-- 5.2 Sign-up handler ---------------------------------------------------------
-- The app calls supabase.auth.sign_up(email, password, options.data = {...}).
-- This trigger turns that metadata into a school and/or profile row.
--
--   registration_kind = 'school'  -> creates a NEW school, caller becomes its admin
--   registration_kind = 'member'  -> joins an EXISTING school by code, status = pending
--
-- A member can only ever become 'student' or 'teacher'. Anything else
-- (including role = 'admin') is treated as 'student', so nobody can obtain
-- admin rights over an existing school through sign-up.
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer
set search_path = public
as $$
declare
  meta        jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  kind        text  := coalesce(meta ->> 'registration_kind', 'member');
  v_name      text  := btrim(coalesce(meta ->> 'full_name', ''));
  v_class     text  := nullif(btrim(coalesce(meta ->> 'class_name', '')), '');
  v_section   text  := nullif(btrim(coalesce(meta ->> 'section', '')), '');
  v_school    public.schools%rowtype;
  v_role      public.user_role;
  v_school_nm text;
begin
  if char_length(v_name) < 2 then
    raise exception 'Full name is required';
  end if;

  if kind = 'school' then
    v_school_nm := btrim(coalesce(meta ->> 'school_name', ''));
    if char_length(v_school_nm) < 2 then
      raise exception 'School name is required';
    end if;

    insert into public.schools (name, school_code, created_by)
    values (v_school_nm, public.generate_school_code(), new.id)
    returning * into v_school;

    insert into public.profiles (id, school_id, full_name, email, class_name, section, role, status)
    values (new.id, v_school.id, v_name, new.email, v_class, v_section, 'admin', 'approved');

  else
    select * into v_school
    from public.schools
    where school_code = upper(regexp_replace(coalesce(meta ->> 'school_code', ''), '[^A-Za-z0-9]', '', 'g'));

    if not found then
      raise exception 'Invalid school code';
    end if;

    v_role := case when meta ->> 'role' = 'teacher'
                   then 'teacher'::public.user_role
                   else 'student'::public.user_role end;

    insert into public.profiles (id, school_id, full_name, email, class_name, section, role, status)
    values (new.id, v_school.id, v_name, new.email, v_class, v_section, v_role, 'pending');
  end if;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5.3 Keep reporter_name in sync when a member renames themselves -------------
create or replace function public.profiles_after_name_change()
returns trigger
language plpgsql security definer
set search_path = public
as $$
begin
  update public.items set reporter_name = new.full_name where reporter_id = new.id;
  return null;
end;
$$;

drop trigger if exists profiles_name_sync on public.profiles;
create trigger profiles_name_sync
  after update of full_name on public.profiles
  for each row
  when (old.full_name is distinct from new.full_name)
  execute function public.profiles_after_name_change();

-- 5.4 Items: server decides who/where/status on insert ------------------------
-- The client never sends school_id, reporter_id, reporter_name or status.
create or replace function public.items_before_insert()
returns trigger
language plpgsql security definer
set search_path = public
as $$
declare
  p public.profiles%rowtype;
begin
  select * into p from public.profiles where id = (select auth.uid()) and status = 'approved';
  if not found then
    raise exception 'Only approved school members can create reports' using errcode = '42501';
  end if;

  if new.event_date > current_date + 1 then
    raise exception 'The date cannot be in the future';
  end if;

  new.school_id     := p.school_id;
  new.reporter_id   := p.id;
  new.reporter_name := p.full_name;
  new.status        := 'open';
  return new;
end;
$$;

drop trigger if exists items_bi on public.items;
create trigger items_bi before insert on public.items
  for each row execute function public.items_before_insert();

-- 5.5 Items: status transition rules on update --------------------------------
--   Admin    : any transition (remove, restore, resolve ...)
--   Reporter : open -> resolved, claimed -> resolved, resolved -> open ONLY
--              (cannot mark claimed, cannot un-remove a report)
create or replace function public.items_before_update()
returns trigger
language plpgsql security definer
set search_path = public
as $$
begin
  if new.event_date is distinct from old.event_date and new.event_date > current_date + 1 then
    raise exception 'The date cannot be in the future';
  end if;

  if new.status is distinct from old.status and not public.is_school_admin() then
    if not (
         (old.status in ('open', 'claimed') and new.status = 'resolved')
      or (old.status = 'resolved' and new.status = 'open')
    ) then
      raise exception 'You are not allowed to change the status of this report' using errcode = '42501';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists items_bu on public.items;
create trigger items_bu before update on public.items
  for each row execute function public.items_before_update();

-- 5.6 Items: closing a report closes its pending claims -----------------------
create or replace function public.items_after_status_change()
returns trigger
language plpgsql security definer
set search_path = public
as $$
begin
  if new.status in ('removed', 'resolved') then
    update public.claims
       set status      = 'rejected',
           admin_note  = coalesce(admin_note,
                           case when new.status = 'removed'
                                then 'This report was removed.'
                                else 'This item has already been returned.' end),
           reviewed_at = now()
     where item_id = new.id and status = 'pending';
  end if;
  return null;
end;
$$;

drop trigger if exists items_status_cleanup on public.items;
create trigger items_status_cleanup
  after update of status on public.items
  for each row
  when (old.status is distinct from new.status)
  execute function public.items_after_status_change();


-- -----------------------------------------------------------------------------
-- 6. RPC FUNCTIONS  (called by the app with supabase.rpc(...))
--    Each one re-checks the caller's identity and role on the server.
-- -----------------------------------------------------------------------------

-- 6.1 Public: validate a school code before sign-up (returns the school name) --
create or replace function public.check_school_code(p_code text)
returns text
language sql stable security definer
set search_path = public
as $$
  select name
  from public.schools
  where school_code = upper(regexp_replace(coalesce(p_code, ''), '[^A-Za-z0-9]', '', 'g'))
  limit 1
$$;

-- 6.2 Admin: replace the school code (old code stops working immediately) -----
create or replace function public.regenerate_school_code()
returns text
language plpgsql security definer
set search_path = public
as $$
declare
  v_code text;
begin
  if not public.is_school_admin() then
    raise exception 'Administrator access required' using errcode = '42501';
  end if;

  update public.schools
     set school_code = public.generate_school_code()
   where id = public.current_school_id()
  returning school_code into v_code;

  return v_code;
end;
$$;

-- 6.3 Admin: approve a pending (or previously removed) member -----------------
create or replace function public.approve_member(p_member_id uuid)
returns void
language plpgsql security definer
set search_path = public
as $$
begin
  if not public.is_school_admin() then
    raise exception 'Administrator access required' using errcode = '42501';
  end if;

  update public.profiles
     set status = 'approved'
   where id = p_member_id
     and school_id = public.current_school_id()
     and status in ('pending', 'removed');

  if not found then
    raise exception 'Member not found or already approved';
  end if;
end;
$$;

-- 6.4 Admin: remove a member (also cancels their pending claims) --------------
create or replace function public.remove_member(p_member_id uuid)
returns void
language plpgsql security definer
set search_path = public
as $$
begin
  if not public.is_school_admin() then
    raise exception 'Administrator access required' using errcode = '42501';
  end if;
  if p_member_id = (select auth.uid()) then
    raise exception 'You cannot remove yourself';
  end if;

  update public.profiles
     set status = 'removed'
   where id = p_member_id
     and school_id = public.current_school_id()
     and role <> 'admin'
     and status <> 'removed';

  if not found then
    raise exception 'Member not found, already removed, or an administrator';
  end if;

  update public.claims
     set status = 'cancelled', admin_note = 'Member was removed.'
   where claimant_id = p_member_id and status = 'pending';
end;
$$;

-- 6.5 Member: submit a claim on a found item ----------------------------------
create or replace function public.submit_claim(p_item_id uuid, p_ownership_details text)
returns public.claims
language plpgsql security definer
set search_path = public
as $$
declare
  v_school uuid := public.current_school_id();
  v_uid    uuid := (select auth.uid());
  v_item   public.items%rowtype;
  v_claim  public.claims;
begin
  if v_school is null then
    raise exception 'Your membership has not been approved' using errcode = '42501';
  end if;
  if char_length(btrim(coalesce(p_ownership_details, ''))) < 10 then
    raise exception 'Please describe how you can prove ownership (at least 10 characters)';
  end if;

  select * into v_item from public.items where id = p_item_id and school_id = v_school;
  if not found then
    raise exception 'Item not found';
  end if;
  if v_item.report_type <> 'found' then
    raise exception 'Only found items can be claimed';
  end if;
  if v_item.status <> 'open' then
    raise exception 'This item is no longer available to claim';
  end if;
  if v_item.reporter_id = v_uid then
    raise exception 'You cannot claim your own report';
  end if;

  insert into public.claims (school_id, item_id, claimant_id, ownership_details)
  values (v_school, p_item_id, v_uid, btrim(p_ownership_details))
  returning * into v_claim;

  return v_claim;
exception
  when unique_violation then
    raise exception 'You already have an active claim for this item';
end;
$$;

-- 6.6 Member: cancel one of their own pending claims --------------------------
create or replace function public.cancel_claim(p_claim_id uuid)
returns public.claims
language plpgsql security definer
set search_path = public
as $$
declare
  v_claim public.claims;
begin
  update public.claims
     set status = 'cancelled'
   where id = p_claim_id
     and claimant_id = (select auth.uid())
     and status = 'pending'
  returning * into v_claim;

  if not found then
    raise exception 'Only your own pending claims can be cancelled';
  end if;
  return v_claim;
end;
$$;

-- 6.7 Admin: approve or reject a claim ----------------------------------------
create or replace function public.review_claim(p_claim_id uuid, p_decision text, p_note text default null)
returns public.claims
language plpgsql security definer
set search_path = public
as $$
declare
  v_school uuid := public.current_school_id();
  v_claim  public.claims;
begin
  if not public.is_school_admin() then
    raise exception 'Administrator access required' using errcode = '42501';
  end if;
  if p_decision not in ('approved', 'rejected') then
    raise exception 'Decision must be approved or rejected';
  end if;

  select * into v_claim
  from public.claims
  where id = p_claim_id and school_id = v_school
  for update;

  if not found then
    raise exception 'Claim not found';
  end if;
  if v_claim.status <> 'pending' then
    raise exception 'This claim has already been %', v_claim.status;
  end if;

  update public.claims
     set status      = p_decision::public.claim_status,
         admin_note  = nullif(btrim(coalesce(p_note, '')), ''),
         reviewed_by = (select auth.uid()),
         reviewed_at = now()
   where id = p_claim_id
  returning * into v_claim;

  if p_decision = 'approved' then
    update public.items
       set status = 'claimed'
     where id = v_claim.item_id and school_id = v_school and status = 'open';

    -- any other waiting claims on the same item are closed
    update public.claims
       set status      = 'rejected',
           admin_note  = coalesce(admin_note, 'Another claim for this item was approved.'),
           reviewed_by = (select auth.uid()),
           reviewed_at = now()
     where item_id = v_claim.item_id and status = 'pending' and id <> p_claim_id;
  end if;

  return v_claim;
end;
$$;

-- 6.8 Dashboard counters ------------------------------------------------------
create or replace function public.school_stats()
returns jsonb
language plpgsql stable security definer
set search_path = public
as $$
declare
  v_school uuid    := public.current_school_id();
  v_uid    uuid    := (select auth.uid());
  v_admin  boolean := public.is_school_admin();
begin
  if v_school is null then
    return null;
  end if;

  return jsonb_build_object(
    'lost_open',         (select count(*) from public.items  where school_id = v_school and report_type = 'lost'  and status = 'open'),
    'found_open',        (select count(*) from public.items  where school_id = v_school and report_type = 'found' and status = 'open'),
    'resolved',          (select count(*) from public.items  where school_id = v_school and status = 'resolved'),
    'my_reports',        (select count(*) from public.items  where reporter_id = v_uid and status <> 'removed'),
    'my_pending_claims', (select count(*) from public.claims where claimant_id = v_uid and status = 'pending'),
    'pending_members',   case when v_admin then (select count(*) from public.profiles where school_id = v_school and status = 'pending') end,
    'pending_claims',    case when v_admin then (select count(*) from public.claims   where school_id = v_school and status = 'pending') end
  );
end;
$$;


-- -----------------------------------------------------------------------------
-- 7. SEED DATA
-- -----------------------------------------------------------------------------
insert into public.categories (name, sort_order) values
  ('Electronics',               10),
  ('Books & Stationery',        20),
  ('Clothing & Uniform',        30),
  ('Bags',                      40),
  ('Water Bottles & Lunch Boxes', 50),
  ('Sports Equipment',          60),
  ('Jewellery & Accessories',   70),
  ('Keys & ID Cards',           80),
  ('Musical Instruments',       90),
  ('Other',                    999)
on conflict (name) do nothing;
