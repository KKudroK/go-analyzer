"""Go os.file references; descriptor observations do not prove an open kernel FD.

Layout authority: Go 1.26 src/os/file_unix.go and src/internal/poll/fd_unix.go.
Field addresses come from recovered runtime types, not hardcoded offsets.
"""

def extract_files(index):
    records=[]
    for view in index.named('os.file','os'):
        fd=index.integer(view['id'],('pfd','Sysfd'),minimum=-1)
        path=index.text(view['id'],('name',))
        row=index.record('file',view,dict(fd=fd,path=path),package='os',
            fd_state='negative_or_closed' if fd['value']==-1 else 'nonnegative_unverified' if fd['status']=='valid' else 'unknown')
        records.append(row)
        if len(records)>index.max_records:break
    return index.report(records,scope='recovered_os_file_objects; path_is_stored_name; no_kernel_fd_validation')
