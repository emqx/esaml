%% esaml - SAML for erlang
%%
%% Distributed subject to the terms of the 2-clause BSD license, see
%% the LICENSE file in the root of the distribution.

%% @doc Parser for incoming SAML messages.
%%
%% Builds the same records as `xmerl_scan:string/2' does with the
%% `namespace_conformant' option, so the result works with `xmerl_xpath',
%% `xmerl_c14n' and `xmerl_dsig'. The differences are:
%% <ul>
%% <li>Only the names and namespaces listed in this module are atoms. Any other
%%     name or namespace is a string, and no XPath query matches it. A name
%%     with a prefix is always a string: compare `nsinfo' or `expanded_name'
%%     instead. A name that a new XPath query uses must be added to
%%     `known_name/1'.</li>
%% <li>A DOCTYPE with declarations or an external identifier is rejected. SAML
%%     does not use them.</li>
%% <li>The `parents' and `pos' fields are not set.</li>
%% </ul>
-module(esaml_xml).

-export([scan/1]).

-include_lib("xmerl/include/xmerl.hrl").

-define(XML_NS, 'http://www.w3.org/XML/1998/namespace').

-record(state, {
    %% Namespaces in scope
    namespace = #xmlNamespace{} :: #xmlNamespace{},
    %% Namespace declarations of the next element, last one first
    declared = [] :: [{Prefix :: string(), Uri :: string()}],
    %% Text pieces not yet added to the open element, last one first
    text = [] :: [string()],
    %% Open elements, innermost first. The content is in reverse order.
    %% Each one comes with the namespaces in scope around it.
    open = [] :: [{#xmlElement{}, #xmlNamespace{}}],
    root :: undefined | #xmlElement{}
}).

%% @doc Parse an XML document. Raises an error when it is not acceptable.
-spec scan(Xml :: binary()) -> #xmlElement{}.
scan(Xml) when is_binary(Xml) ->
    Options = [{event_fun, fun handle_event/3}, {event_state, #state{}}],
    case xmerl_sax_parser:stream(Xml, Options) of
        {ok, #state{root = #xmlElement{} = Root}, _Rest} -> Root;
        {_Tag, _Location, Reason, _EndTags, _State} -> error({invalid_xml, Reason});
        {_Tag, Reason} -> error({invalid_xml, Reason})
    end.

%% `xmerl_sax_parser' accepts only this form of exception from the event callback
-spec invalid(Reason :: term()) -> no_return().
invalid(Reason) ->
    throw({invalid, Reason}).

handle_event(Event, _Location, State) ->
    handle_event(Event, State).

handle_event({characters, Text}, State = #state{text = Acc}) ->
    State#state{text = [Text | Acc]};
handle_event({ignorableWhitespace, Text}, State = #state{text = Acc}) ->
    State#state{text = [Text | Acc]};
handle_event({startDTD, _Name, _PublicId, _SystemId}, _State) ->
    invalid(doctype_not_allowed);
handle_event({startPrefixMapping, Prefix, Uri}, State = #state{declared = Declared}) ->
    case lists:keymember(Prefix, 1, Declared) of
        true -> invalid({duplicate_namespace_declaration, Prefix});
        false -> State#state{declared = [{Prefix, Uri} | Declared]}
    end;
handle_event({startElement, _Uri, Local, {Prefix, _}, Attributes}, State0) ->
    State = #state{namespace = Outer, declared = Declared, open = Open} = flush_text(State0),
    Namespace = lists:foldr(fun declare/2, Outer, Declared),
    {Name, NsInfo, ExpandedName} = element_name(Prefix, Local, Namespace),
    Attrs = [attribute(A, Namespace) || A <- Attributes],
    check_unique_attributes(Attrs, #{}),
    Element = #xmlElement{
        name = Name,
        nsinfo = NsInfo,
        expanded_name = ExpandedName,
        namespace = Namespace,
        attributes = [declaration(D, Namespace) || D <- lists:reverse(Declared)] ++ Attrs,
        content = []
    },
    State#state{namespace = Namespace, declared = [], open = [{Element, Outer} | Open]};
handle_event({endElement, _Uri, _Local, _QName}, State0) ->
    State = #state{open = [{Element0, Outer} | Open]} = flush_text(State0),
    Element = Element0#xmlElement{content = lists:reverse(Element0#xmlElement.content)},
    case Open of
        [] -> State#state{namespace = Outer, open = [], root = Element};
        _ -> add_content(Element, State#state{namespace = Outer, open = Open})
    end;
handle_event({comment, Text}, State) ->
    %% Must stay in the tree: it separates the text before it from the text after it
    add_content(#xmlComment{value = Text}, flush_text(State));
handle_event({processingInstruction, Target, Data}, State) ->
    add_content(#xmlPI{name = Target, value = Data}, flush_text(State));
handle_event(_Event, State) ->
    State.

flush_text(State = #state{text = []}) ->
    State;
flush_text(State = #state{text = Acc}) ->
    add_content(#xmlText{value = lists:append(lists:reverse(Acc))}, State#state{text = []}).

%% Content outside of the root element is not kept
add_content(_Node, State = #state{open = []}) ->
    State;
add_content(Node, State = #state{open = [{Element = #xmlElement{content = Content}, Outer} | Open]}) ->
    State#state{open = [{Element#xmlElement{content = [Node | Content]}, Outer} | Open]}.

declare({"", Uri}, Namespace) ->
    Namespace#xmlNamespace{default = known_uri(Uri)};
declare({Prefix, Uri}, Namespace = #xmlNamespace{nodes = Nodes}) ->
    Namespace#xmlNamespace{nodes = lists:keystore(Prefix, 1, Nodes, {Prefix, known_uri(Uri)})}.

declaration({"", Uri}, Namespace) ->
    #xmlAttribute{name = xmlns, expanded_name = xmlns, namespace = Namespace, value = Uri};
declaration({Prefix, Uri}, Namespace) ->
    #xmlAttribute{
        name = "xmlns:" ++ Prefix,
        nsinfo = {"xmlns", Prefix},
        expanded_name = {"xmlns", Prefix},
        namespace = Namespace,
        value = Uri
    }.

%% Different prefixes can resolve to the same namespace.
check_unique_attributes([], _Seen) ->
    ok;
check_unique_attributes([#xmlAttribute{expanded_name = Name} | Rest], Seen) ->
    case maps:is_key(Name, Seen) of
        true -> invalid({duplicate_attribute, Name});
        false -> check_unique_attributes(Rest, Seen#{Name => true})
    end.

attribute({_Uri, "", Local, Value}, Namespace) ->
    %% The default namespace does not apply to attributes
    Name = known_name(Local),
    #xmlAttribute{name = Name, expanded_name = Name, namespace = Namespace, value = Value};
attribute({_Uri, Prefix, Local, Value}, Namespace) ->
    {Name, NsInfo, ExpandedName} = prefixed_name(Prefix, Local, Namespace),
    #xmlAttribute{
        name = Name,
        nsinfo = NsInfo,
        expanded_name = ExpandedName,
        namespace = Namespace,
        value = Value
    }.

element_name("", Local, #xmlNamespace{default = []}) ->
    Name = known_name(Local),
    {Name, [], Name};
element_name("", Local, #xmlNamespace{default = Default}) ->
    Name = known_name(Local),
    {Name, [], {Default, Name}};
element_name(Prefix, Local, Namespace) ->
    prefixed_name(Prefix, Local, Namespace).

prefixed_name(Prefix, Local, #xmlNamespace{nodes = Nodes}) ->
    Uri =
        case lists:keyfind(Prefix, 1, Nodes) of
            {_, Value} -> Value;
            false when Prefix =:= "xml" -> ?XML_NS;
            false -> invalid({undeclared_namespace_prefix, Prefix})
        end,
    {Prefix ++ ":" ++ Local, {Prefix, Local}, {Uri, known_name(Local)}}.

known_uri("") -> '';
known_uri("urn:oasis:names:tc:SAML:2.0:protocol") -> 'urn:oasis:names:tc:SAML:2.0:protocol';
known_uri("urn:oasis:names:tc:SAML:2.0:assertion") -> 'urn:oasis:names:tc:SAML:2.0:assertion';
known_uri("http://www.w3.org/2000/09/xmldsig#") -> 'http://www.w3.org/2000/09/xmldsig#';
known_uri("http://www.w3.org/2001/10/xml-exc-c14n#") -> 'http://www.w3.org/2001/10/xml-exc-c14n#';
known_uri(Uri) -> Uri.

%% Messages
known_name("Response") -> 'Response';
known_name("LogoutRequest") -> 'LogoutRequest';
known_name("LogoutResponse") -> 'LogoutResponse';
known_name("Version") -> 'Version';
known_name("IssueInstant") -> 'IssueInstant';
known_name("Destination") -> 'Destination';
known_name("Reason") -> 'Reason';
known_name("Issuer") -> 'Issuer';
known_name("Status") -> 'Status';
known_name("StatusCode") -> 'StatusCode';
known_name("Value") -> 'Value';
known_name("ID") -> 'ID';
known_name("id") -> 'id';
%% Assertions
known_name("Assertion") -> 'Assertion';
known_name("Subject") -> 'Subject';
known_name("NameID") -> 'NameID';
known_name("SubjectConfirmation") -> 'SubjectConfirmation';
known_name("SubjectConfirmationData") -> 'SubjectConfirmationData';
known_name("Method") -> 'Method';
known_name("Recipient") -> 'Recipient';
known_name("NotBefore") -> 'NotBefore';
known_name("NotOnOrAfter") -> 'NotOnOrAfter';
known_name("Conditions") -> 'Conditions';
known_name("AudienceRestriction") -> 'AudienceRestriction';
known_name("Audience") -> 'Audience';
known_name("AttributeStatement") -> 'AttributeStatement';
known_name("Attribute") -> 'Attribute';
known_name("AttributeValue") -> 'AttributeValue';
known_name("Name") -> 'Name';
%% Signatures
known_name("Signature") -> 'Signature';
known_name("SignedInfo") -> 'SignedInfo';
known_name("SignatureMethod") -> 'SignatureMethod';
known_name("CanonicalizationMethod") -> 'CanonicalizationMethod';
known_name("Reference") -> 'Reference';
known_name("Transforms") -> 'Transforms';
known_name("Transform") -> 'Transform';
known_name("InclusiveNamespaces") -> 'InclusiveNamespaces';
known_name("PrefixList") -> 'PrefixList';
known_name("DigestValue") -> 'DigestValue';
known_name("SignatureValue") -> 'SignatureValue';
known_name("X509Certificate") -> 'X509Certificate';
known_name("Algorithm") -> 'Algorithm';
known_name(Name) -> Name.
