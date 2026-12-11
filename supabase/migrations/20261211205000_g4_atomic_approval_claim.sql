-- G4: approval fallback schema and atomic cross-worker execution claiming.

do $$
begin
  if to_regclass('public.approvals') is null then
    raise exception 'public.approvals does not exist; create it before applying G4 migration';
  end;
end $$;

alter table public.approvals
  add column if not exists created_at timestamptz,
  add column if not exists decided_at timestamptz,
  add column if not exists response_evidence jsonb,
  add column if not exists execution_status text,
  add column if not exists execution_claimed_at timestamptz,
  add column if not exists execution_started_at timestamptz,
  add column if not exists execution_finished_at timestamptz,
  add column if not exists execution_worker_id text,
  add column if not exists execution_attempt integer,
  add column if not exists execution_error text,
  add column if not exists idempotency_key text,
  add column if not exists execution_lease_expires_at timestamptz;

update public.approvals
set created_at = coalesce(created_at, now())
where created_at is null;

update public.approvals
set response_evidence = '{}'::jsonb
where response_evidence is null;

update public.approvals
set execution_status = 'not_started'
where execution_status is null;

update public.approvals
set execution_attempt = 0
where execution_attempt is null;

update public.approvals
set status = 'pending'
where status is null;

update public.approvals
set status = 'rejected'
where status in ('denied', 'canceled', 'cancelled');

update public.approvals
set execution_status = 'skipped',
    execution_finished_at = coalesce(execution_finished_at, now())
where status = 'pending'
  and created_at < now() - interval '15 minutes';

alter table public.approvals
  alter column created_at set default now(),
  alter column created_at set not null,
  alter column response_evidence set default '{}'::jsonb,
  alter column response_evidence set not null,
  alter column execution_status set default 'not_started',
  alter column execution_status set not null,
  alter column execution_attempt set default 0,
  alter column execution_attempt set not null,
  alter column status set default 'pending',
  alter column status set not null;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'approvals_status_check'
      and conrelid = 'public.approvals'::regclass
  ) then
    alter table public.approvals
      add constraint approvals_status_check
      check (status in ('pending', 'approved', 'rejected'));
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'approvals_execution_status_check'
      and conrelid = 'public.approvals'::regclass
  ) then
    alter table public.approvals
      add constraint approvals_execution_status_check
      check (execution_status in (
        'not_started', 'claimed', 'running', 'succeeded', 'failed', 'skipped'
      ));
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'approvals_execution_attempt_check'
      and conrelid = 'public.approvals'::regclass
  ) then
    alter table public.approvals
      add constraint approvals_execution_attempt_check
      check (execution_attempt >= 0);
  end if;

  if not exists (
    select 1 from pg_constraint
    where conname = 'approvals_idempotency_key_unique'
      and conrelid = 'public.approvals'::regclass
  ) then
    alter table public.approvals
      add constraint approvals_idempotency_key_unique unique (idempotency_key);
  end if;
end $$;

create index if not exists approvals_run_status_created_idx
  on public.approvals (run_id, status, created_at);

create index if not exists approvals_execution_status_idx
  on public.approvals (execution_status, execution_lease_expires_at);

create index if not exists approvals_idempotency_key_idx
  on public.approvals (idempotency_key)
  where idempotency_key is not null;

create or replace function public.claim_approval(
  p_run_id text,
  p_approval_id text,
  p_worker_id text,
  p_idempotency_key text,
  p_timeout_seconds integer default 900
)
returns boolean
language sql
volatile
as $$
  update public.approvals
  set
    execution_status = 'claimed',
    execution_claimed_at = now(),
    execution_started_at = null,
    execution_finished_at = null,
    execution_worker_id = p_worker_id,
    execution_attempt = execution_attempt + 1,
    execution_error = null,
    idempotency_key = coalesce(idempotency_key, p_idempotency_key),
    execution_lease_expires_at = now() + interval '10 minutes'
  where run_id = p_run_id
    and id = p_approval_id
    and status = 'approved'
    and created_at >= now() - make_interval(secs => p_timeout_seconds)
    and execution_status in ('not_started', 'failed')
  returning true;
$$;

create or replace function public.start_approval_execution(
  p_run_id text,
  p_approval_id text,
  p_worker_id text
)
returns boolean
language sql
volatile
as $$
  update public.approvals
  set
    execution_status = 'running',
    execution_started_at = now(),
    execution_lease_expires_at = now() + interval '10 minutes'
  where run_id = p_run_id
    and id = p_approval_id
    and execution_status = 'claimed'
    and execution_worker_id = p_worker_id
  returning true;
$$;

create or replace function public.finish_approval_execution(
  p_run_id text,
  p_approval_id text,
  p_worker_id text,
  p_success boolean,
  p_error text default null,
  p_response_evidence jsonb default null
)
returns boolean
language sql
volatile
as $$
  update public.approvals
  set
    execution_status = case when p_success then 'succeeded' else 'failed' end,
    execution_finished_at = now(),
    execution_lease_expires_at = null,
    execution_error = p_error,
    response_evidence = coalesce(p_response_evidence, response_evidence)
  where run_id = p_run_id
    and id = p_approval_id
    and execution_worker_id = p_worker_id
    and execution_status in ('claimed', 'running')
  returning true;
$$;

create or replace function public.skip_timed_out_approval(
  p_run_id text,
  p_approval_id text,
  p_timeout_seconds integer default 900
)
returns boolean
language sql
volatile
as $$
  update public.approvals
  set
    execution_status = 'skipped',
    execution_finished_at = now()
  where run_id = p_run_id
    and id = p_approval_id
    and status in ('pending', 'approved')
    and created_at < now() - make_interval(secs => p_timeout_seconds)
    and execution_status in ('not_started', 'failed')
  returning true;
$$;

create or replace function public.recover_expired_approval_executions(
  p_timeout_seconds integer default 900
)
returns integer
language sql
volatile
as $$
  with recovered as (
    update public.approvals
    set
      execution_status = 'failed',
      execution_finished_at = now(),
      execution_error = 'worker lease expired',
      execution_lease_expires_at = null
    where execution_status in ('claimed', 'running')
      and execution_lease_expires_at is not null
      and execution_lease_expires_at < now()
    returning 1
  )
  select count(*)::integer from recovered;
$$;

revoke execute on function public.claim_approval(text, text, text, text, integer) from public, anon, authenticated;
revoke execute on function public.start_approval_execution(text, text, text) from public, anon, authenticated;
revoke execute on function public.finish_approval_execution(text, text, text, boolean, text, jsonb) from public, anon, authenticated;
revoke execute on function public.skip_timed_out_approval(text, text, integer) from public, anon, authenticated;
revoke execute on function public.recover_expired_approval_executions(integer) from public, anon, authenticated;

grant execute on function public.claim_approval(text, text, text, text, integer) to service_role;
grant execute on function public.start_approval_execution(text, text, text) to service_role;
grant execute on function public.finish_approval_execution(text, text, text, boolean, text, jsonb) to service_role;
grant execute on function public.skip_timed_out_approval(text, text, integer) to service_role;
grant execute on function public.recover_expired_approval_executions(integer) to service_role;
