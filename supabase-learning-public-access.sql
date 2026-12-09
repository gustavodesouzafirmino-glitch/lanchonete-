drop policy if exists "Admins insert products" on public.products;
drop policy if exists "Admins update products" on public.products;
drop policy if exists "Admins delete products" on public.products;

create policy "Active users insert products"
  on public.products for insert to authenticated
  with check ((select public.is_active_user()));

create policy "Active users update products"
  on public.products for update to authenticated
  using ((select public.is_active_user()))
  with check ((select public.is_active_user()));

create policy "Active users delete products"
  on public.products for delete to authenticated
  using ((select public.is_active_user()));

drop policy if exists "Users read own sales or admins read all" on public.sales;
drop policy if exists "Admins delete sales" on public.sales;

create policy "Active users read all sales"
  on public.sales for select to authenticated
  using ((select public.is_active_user()));

create policy "Active users delete sales"
  on public.sales for delete to authenticated
  using ((select public.is_active_user()));

drop policy if exists "Admins upload product photos" on storage.objects;
drop policy if exists "Admins update product photos" on storage.objects;
drop policy if exists "Admins delete product photos" on storage.objects;

grant insert, update, delete on storage.objects to authenticated;

create policy "Active users upload product photos"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'product-photos' and (select public.is_active_user()));

create policy "Active users update product photos"
  on storage.objects for update to authenticated
  using (bucket_id = 'product-photos' and (select public.is_active_user()))
  with check (bucket_id = 'product-photos' and (select public.is_active_user()));

create policy "Active users delete product photos"
  on storage.objects for delete to authenticated
  using (bucket_id = 'product-photos' and (select public.is_active_user()));
