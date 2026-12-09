CREATE TABLE users
(
    employee_id String,
    enabled Bool,

    role Enum8(
        'Operator' = 1,
        'LineLeader' = 2,
        'Supervisor' = 3,
        'AreaManager' = 4,
        'Maintenance' = 5,
        'Quality' = 6,
        'Admin' = 7
    ),

    scope_type Enum8(
        'Lines' = 1,
        'Global' = 2
    ),

    line_ids Array(LowCardinality(String)),

    updated_at DateTime64(6, 'UTC') DEFAULT now64(6)
)
ENGINE = MergeTree
ORDER BY (employee_id, updated_at);
